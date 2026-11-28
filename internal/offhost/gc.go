package offhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/useteploy/teploy-sandbox/internal/s3"
)

// CollectStats is what one garbage collection removed.
type CollectStats struct {
	// Snapshots is whole snapshots deleted; Objects every object deleted
	// (chunks, manifests, records); Bytes their size.
	Snapshots int
	Objects   int
	Bytes     int64
	// Kept is how many snapshots something still needs.
	Kept int
	// Broken are snapshots that cannot be restored, whatever refers to
	// them: the manifest names chunks the listing does not have, or the
	// snapshot builds, at any remove, on one that has no manifest or is
	// itself missing chunks.
	Broken []string
	// Foreign is how many objects under the store's prefix are not
	// shaped like anything this store writes. They are never touched.
	Foreign int
	// Undated is how many upload attempts could not be aged because the
	// service gave no readable modification time; they are kept.
	Undated int
	// Deferred says snapshots that were due were all left for the next
	// round, because the bucket changed while this one was looking in a
	// way it could not read. Spared is how many of them were kept because
	// something written while it looked refers to them now.
	Deferred bool
	Spared   int
	// Condemned is how many snapshots were found condemned and not
	// decided on (this round's own are not counted); Restored how many
	// condemned manifests were put back, by this round's decision or
	// because a collection that condemned them never finished; Markers
	// how many pins and condemned copies were deleted.
	Condemned, Restored, Markers int
}

// DefaultCondemnBatch is how many due snapshots one collection condemns
// at most (Store.CondemnBatch).
const DefaultCondemnBatch = 256

// MaxChainLimit is the most incremental streams that may follow one
// another, on any daemon: the one bound every walk of a chain (upload,
// restore, verification, collection) goes by. A chain is at most a base
// image, one stream against it, and this many increments.
const MaxChainLimit = 64

// maxChainWalk bounds how far a chain read from remote storage is
// followed. A real chain is never longer; the walk follows whatever a
// manifest says, and one damaged manifest must not hang a daemon.
const maxChainWalk = MaxChainLimit + 2

// MinGCGrace is the shortest grace a daemon should be configured with:
// longer than one chunk's write can stay in the air with every retry,
// and than the moment between a manifest and the record that names it.
const MinGCGrace = time.Hour

// tombstoneGraces is how many graces the records of a destroyed run are
// kept for. A "destroyed" record is the only thing that tells a daemon
// holding a copy of the run that the copy is to go; without it the
// daemon sees a run whose record is missing, which it keeps and
// publishes again (it cannot tell a destroyed run from lost objects). A
// daemon that syncs sees the record long before this; one that was
// away for longer brings the runs it still holds back — unless its own
// retention for them has run out by then, which Store.Tombstones is for.
const tombstoneGraces = 30

// observation is what an upload attempt without a manifest looked like
// when Collect first saw it that way.
type observation struct {
	first time.Time
	count int
	bytes int64
	// modified is the service's time of the object watched, for the
	// objects that are watched one by one (pins and condemned copies).
	modified time.Time
}

// summary is what Collect keeps of a manifest: not its chunk list.
type summary struct {
	parent, purpose, attempt, diskSnapshot string
	chunks                                 int
	stored                                 int64
}

// markChains marks as needed everything a needed snapshot builds on.
func markChains(needed map[string]bool, manifests map[string]*summary) error {
	for id := range maps.Clone(needed) {
		hops := 0
		for parent := id; parent != ""; {
			if hops++; hops > maxChainWalk {
				return fmt.Errorf("the chain of snapshot %s does not end within %d hops", id, maxChainWalk)
			}
			manifest := manifests[parent]
			if manifest == nil {
				break
			}
			needed[parent] = true
			parent = manifest.parent
		}
	}
	return nil
}

// envelopeMaster is the id of the key a stored document's inside is
// sealed by, "" when the document is not an envelope: the master key a
// v1 envelope's data key is wrapped by, or (key custody) the fleet
// metadata key a v2 envelope names in its "fmk" field, read exactly so.
// Rotation moves a record to the next generation under the new key, and
// collection compares this of the generation before the newest with the
// newest's to find the one the old key still protects.
func envelopeMaster(stored []byte) string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(stored, &fields) != nil {
		return ""
	}
	var version int
	if raw, ok := fields["v"]; ok && json.Unmarshal(raw, &version) == nil && version == EnvelopeVersionV2 {
		var fmk string
		if json.Unmarshal(fields["fmk"], &fmk) != nil {
			return ""
		}
		return fmk
	}
	var sealed struct {
		Key string `json:"key"`
	}
	if json.Unmarshal(stored, &sealed) != nil {
		return ""
	}
	id, _, ok := strings.Cut(sealed.Key, ".")
	if !ok {
		return ""
	}
	return id
}

// recordMaster is the key a record as read is under by the id
// envelopeMaster gives: the master of a v1 record's data key, or the
// fleet key a v2 record's envelope names.
func recordMaster(record *Record, key Key) string {
	if record.v2 {
		return record.fmk
	}
	id, _, _ := strings.Cut(key.Wrapped, ".")
	return id
}

// Collect deletes what nothing refers to any more:
//
//   - snapshots that no run's newest record names, that no caller owns,
//     and that no snapshot which is staying builds on (the chain is
//     followed from every manifest that is not itself deleted in this
//     round, referenced or not: an upload's manifest exists a moment
//     before its record does, and what it builds on must outlive that);
//   - chunks no manifest names: the leftovers of an upload that failed,
//     was interrupted, or lost to another upload of the same snapshot;
//   - the records of a destroyed run, once they are tombstoneGraces
//     graces old and no younger than Tombstones; generations older than the one before a run's newest,
//     and that one too when the newest was written under another master
//     key (a rotation replaced it).
//
// Nothing is deleted before THIS daemon has seen it as garbage for
// grace, by its own clock on both ends: a snapshot unreferenced, an
// upload attempt without a manifest and not growing. The service's
// modification times are a second condition, never the only one — a
// collector whose clock is ahead of the service's would otherwise age
// an upload in flight by the difference — and a time the service did
// not give in a form that can be read ages nothing. A daemon that just
// started deletes nothing until it has watched for grace.
//
// Only objects shaped exactly like this store's are considered at all;
// whatever else is under the prefix is counted and left.
//
// A snapshot that is due is deleted by the two-phase delete (condemn,
// and condemn.go): condemned first, then deleted only if no upload
// pinned it in between. Pins, condemned copies another collection left
// behind, and copies beside a manifest are dealt with here too.
//
// If any record or manifest cannot be read (the service fails, the key is
// wrong, an object is damaged), nothing is deleted at all: an incomplete
// view of what is referenced is not a view to delete by. A manifest that
// was listed and is not there when read is not kept, and not acted on
// either: neither its chunks nor any other snapshot goes in that round.
func (s *Store) Collect(ctx context.Context, grace time.Duration) (CollectStats, error) {
	s.collectMu.Lock()
	defer s.collectMu.Unlock()
	var stats CollectStats
	now := s.now()
	old := func(at time.Time) bool { return !now.Before(at.Add(grace)) }
	buried := func(at time.Time) bool {
		return !at.IsZero() && !now.Before(at.Add(max(tombstoneGraces*grace, s.Tombstones)))
	}

	// Runs: every record object, grouped.
	type runObjects struct {
		newest  uint64
		objects map[uint64]s3.Object
	}
	runs := map[string]*runObjects{}
	err := s.objects.Walk(ctx, s.prefix+"run/", func(object s3.Object) error {
		id, generation, ok := s.parseRecordKey(object.Key)
		if !ok {
			stats.Foreign++
			return nil
		}
		entry := runs[id]
		if entry == nil {
			entry = &runObjects{objects: map[uint64]s3.Object{}}
			runs[id] = entry
		}
		entry.objects[generation] = object
		entry.newest = max(entry.newest, generation)
		return nil
	})
	if err != nil {
		return stats, err
	}
	needed := map[string]bool{}
	// liveMemory maps each memory snapshot ID named by a live newest record to
	// the disk snapshot ID on that same record. A PurposeMemory snapshot is
	// kept ONLY while a live newest record names it AND its paired disk
	// snapshot is kept (§4.4).
	liveMemory := map[string]string{}
	seenRuns := make(map[string]uint64, len(runs))
	var doomedRecords []s3.Object
	for id, entry := range runs {
		seenRuns[id] = entry.newest
		// The public section is all a collection reads: a record's state
		// and the snapshot it names are there for every host, and no
		// tenant's key is wanted to decide what nothing refers to.
		record, key, err := s.readRecordPublic(ctx, id, entry.newest)
		if err != nil {
			return stats, fmt.Errorf("collect: record of %s: %w", id, err)
		}
		destroyed := record.State == RecordDestroyed
		if !destroyed && record.Snapshot != "" {
			needed[record.Snapshot] = true
			if record.MemorySnapshot != "" {
				liveMemory[record.MemorySnapshot] = record.Snapshot
			}
		}
		newestMaster := recordMaster(record, key)
		var generations []uint64
		for generation := range entry.objects {
			generations = append(generations, generation)
		}
		sort.Slice(generations, func(i, j int) bool { return generations[i] < generations[j] })
		for _, generation := range generations {
			switch {
			case destroyed && buried(entry.objects[entry.newest].LastModified):
				// Oldest first, so the record that says "destroyed" is the
				// last to go.
				doomedRecords = append(doomedRecords, entry.objects[generation])
			case !destroyed && generation+1 < entry.newest:
				doomedRecords = append(doomedRecords, entry.objects[generation])
			case !destroyed && generation+1 == entry.newest:
				// The generation before the newest stays, except when the
				// newest replaced it under another master key or hold key
				// (or moved from v1 to v2): it is then the last object the
				// old key protects, and what a rotation or re-key is waiting on.
				stored, err := s.objects.Get(ctx, entry.objects[generation].Key, maxSmallObject)
				if errors.Is(err, s3.ErrNotFound) {
					continue
				}
				if err != nil {
					return stats, fmt.Errorf("collect: record of %s: %w", id, err)
				}
				if before := envelopeMaster(stored); before != "" && before != newestMaster {
					doomedRecords = append(doomedRecords, entry.objects[generation])
					continue
				}
				if s.v2() && s.recordSupersededByKey(id, generation, stored, record) {
					doomedRecords = append(doomedRecords, entry.objects[generation])
				}
			}
		}
	}

	// Snapshots: every object, counted by snapshot and upload attempt.
	// Nothing is held per object but pins, which are few per snapshot
	// and short-lived.
	type attemptInfo struct {
		count   int
		bytes   int64
		newest  time.Time
		undated bool
	}
	type snapshotEntry struct {
		manifest  *s3.Object
		condemned *s3.Object
		pins      []s3.Object
		attempts  map[string]*attemptInfo
	}
	snapshots := map[string]*snapshotEntry{}
	snapPrefix := s.prefix + "snap/"
	err = s.objects.Walk(ctx, snapPrefix, func(object s3.Object) error {
		rest, ok := strings.CutPrefix(object.Key, snapPrefix)
		if !ok {
			stats.Foreign++
			return nil
		}
		id, name, ok := strings.Cut(rest, "/")
		if !ok || !validID(id) {
			stats.Foreign++
			return nil
		}
		attempt, index, chunk := strings.Cut(name, "/")
		pin := chunk && attempt == pinDir && validPin(index)
		if name != "manifest" && name != condemnedName && !pin && (!chunk || !validAttempt(attempt) || !validIndex(index)) {
			stats.Foreign++
			return nil
		}
		entry := snapshots[id]
		if entry == nil {
			entry = &snapshotEntry{attempts: map[string]*attemptInfo{}}
			snapshots[id] = entry
		}
		switch {
		case name == "manifest":
			entry.manifest = &object
			return nil
		case name == condemnedName:
			entry.condemned = &object
			return nil
		case pin:
			entry.pins = append(entry.pins, object)
			return nil
		}
		info := entry.attempts[attempt]
		if info == nil {
			info = &attemptInfo{}
			entry.attempts[attempt] = info
		}
		info.count++
		info.bytes += object.Size
		if object.LastModified.IsZero() {
			info.undated = true
		} else if object.LastModified.After(info.newest) {
			info.newest = object.LastModified
		}
		return nil
	})
	if err != nil {
		return stats, err
	}
	manifests := map[string]*summary{}
	vanished := map[string]bool{}
	broken := map[string]string{}
	for id, entry := range snapshots {
		if entry.manifest == nil {
			continue
		}
		manifest, _, err := s.Manifest(ctx, id)
		if err != nil {
			if errors.Is(err, ErrNoSnapshot) {
				// Listed in this very round and not there now: another
				// collector, a caller's delete — or a service that
				// answered wrongly once. Nothing of it is acted on, and
				// since what it builds on can no longer be told, no
				// snapshot is deleted in this round.
				vanished[id] = true
				continue
			}
			return stats, fmt.Errorf("collect: %w", err)
		}
		manifests[id] = &summary{parent: manifest.Parent, purpose: manifest.Purpose, attempt: manifest.Attempt,
			diskSnapshot: manifest.DiskSnapshot, chunks: len(manifest.Chunks), stored: manifest.StoredBytes}
		if manifest.Purpose == PurposeSnapshot {
			needed[id] = true
		}
		if listed := entry.attempts[manifest.Attempt]; listed == nil || listed.count != len(manifest.Chunks) || listed.bytes != manifest.StoredBytes {
			broken[id] = "its manifest names chunks that are not there"
		}
	}

	// Condemned copies: a collection (this daemon's or another's) has
	// condemned the snapshot and not yet decided, or crashed before it
	// finished. Read like manifests: what such a snapshot builds on is
	// kept while it may come back, and its own chunks are not anyone's
	// garbage while a copy of its manifest names them.
	type condemnation struct {
		raw      []byte
		summary  *summary
		manifest *Manifest
		// stale: this daemon has watched it stand for the grace.
		stale, earlyAged bool
		// modified is the copy's time as listed: it is acted on only if
		// it is still that very copy.
		modified time.Time
	}
	condemnations := map[string]*condemnation{}
	// leftovers are condemned copies beside a manifest, aged, as listed.
	var leftovers []s3.Object
	watched := map[string]bool{}
	for id, entry := range snapshots {
		if entry.condemned == nil {
			continue
		}
		raw, err := s.objects.Get(ctx, s.condemnedKey(id), maxSmallObject)
		if errors.Is(err, s3.ErrNotFound) {
			// Its collection finished between the listing and now:
			// what it builds on cannot be told any more.
			vanished[id] = true
			continue
		}
		if err != nil {
			return stats, fmt.Errorf("collect: condemned copy of %s: %w", id, err)
		}
		manifest, err := s.parseManifest(id, raw)
		if err != nil {
			return stats, fmt.Errorf("collect: condemned copy of %s: %w", id, err)
		}
		name := id + "/" + condemnedName
		watched[name] = true
		seen, known := s.garbage[name]
		modified := entry.condemned.LastModified
		if !known || !seen.modified.Equal(modified) {
			seen = observation{first: now, modified: modified}
			s.garbage[name] = seen
		}
		aged := old(seen.first) && !modified.IsZero() && old(modified)
		if entry.manifest != nil {
			// The manifest is there: a condemnation that never got to
			// deleting it, or a restore that never got to deleting
			// this. Garbage, once it has stood for the grace by this
			// daemon's own watch — the service's time is not needed:
			// deleting a copy beside a manifest is safe whatever the
			// copy's collection is doing (it keeps the bytes it would
			// put back, its listing then shows the copy gone, which it
			// takes for a listing that is behind, and it deletes no
			// chunks of a snapshot whose copy no longer stands). On a
			// service whose times cannot be read this is what lets a
			// crash's leftover go, and a rotation finish.
			if old(seen.first) {
				leftovers = append(leftovers, *entry.condemned)
			}
			continue
		}
		// earlyAged: this daemon has watched it for three quarters of the
		// grace. The collection that wrote it stops deleting at half the
		// grace after its last look (condemn, step 3), which was before
		// this daemon first saw the copy; three quarters leaves a quarter
		// of the grace between that bound and this daemon acting, for the
		// owner's last check, the delete right after it, and clocks that
		// run at slightly different rates. Only then may another
		// collection act on it early.
		earlyAged := !now.Before(seen.first.Add(grace*3/4)) && !modified.IsZero()
		condemnations[id] = &condemnation{raw: raw, manifest: manifest, stale: aged, earlyAged: earlyAged, modified: modified,
			summary: &summary{parent: manifest.Parent, purpose: manifest.Purpose, attempt: manifest.Attempt,
				diskSnapshot: manifest.DiskSnapshot, chunks: len(manifest.Chunks), stored: manifest.StoredBytes}}
		stats.Condemned++
	}

	// Pins: every one keeps its snapshot, and all that snapshot builds
	// on, until this daemon has watched it for the grace.
	pinned := map[string]bool{}
	var doomedPins []string
	doomedPin := map[string]bool{}
	seenPins := map[string]bool{}
	for id, entry := range snapshots {
		for _, object := range entry.pins {
			seenPins[object.Key] = true
			name := strings.TrimPrefix(object.Key, snapPrefix)
			watched[name] = true
			seen, known := s.garbage[name]
			if !known {
				seen = observation{first: now, modified: object.LastModified}
				s.garbage[name] = seen
			}
			if old(seen.first) && !object.LastModified.IsZero() && old(object.LastModified) {
				doomedPins = append(doomedPins, object.Key)
				doomedPin[object.Key] = true
				continue
			}
			pinned[id] = true
		}
	}

	// What a chain is made of: manifests, and the copies of the
	// condemned ones, which may yet come back. What is protected is not
	// deleted in this round, without being referred to: a pin, or a
	// condemnation another collection is deciding about right now, and
	// everything either builds on. The time a snapshot has been seen
	// unreferenced keeps running through it; a pin is there to cover a
	// moment, not to keep what nothing refers to.
	chains := maps.Clone(manifests)
	protected := map[string]bool{}
	for id, condemned := range condemnations {
		chains[id] = condemned.summary
		if !condemned.stale {
			protected[id] = true
		}
	}
	for id := range pinned {
		protected[id] = true
	}
	if err := markChains(protected, chains); err != nil {
		return stats, fmt.Errorf("collect: %w", err)
	}

	// And the ones whose own chunks are all there and whose chain is not:
	// a snapshot that builds on one that is gone restores no better. No
	// daemon's scrub looks at a caller's snapshot, so this is the only
	// place one in that state is ever named.
	for id := range manifests {
		if broken[id] != "" {
			continue
		}
		hops := 0
		for parent := manifests[id].parent; parent != ""; parent = chains[parent].parent {
			if hops++; hops > maxChainWalk || vanished[parent] {
				break
			}
			if manifests[parent] == nil && condemnations[parent] != nil {
				// Being decided about; not broken by that alone.
				break
			}
			if manifests[parent] == nil {
				broken[id] = fmt.Sprintf("it builds on snapshot %s, which has no manifest", parent)
				break
			}
			if own := broken[parent]; own != "" && !strings.HasPrefix(own, "it builds on") {
				broken[id] = fmt.Sprintf("it builds on snapshot %s, which is missing chunks", parent)
				break
			}
		}
	}
	// Mark PurposeMemory manifests broken if their paired disk snapshot is missing or broken.
	for id, m := range manifests {
		if m.purpose != PurposeMemory || broken[id] != "" {
			continue
		}
		disk := m.diskSnapshot
		if disk == "" || vanished[disk] {
			continue
		}
		if manifests[disk] == nil && condemnations[disk] != nil {
			continue
		}
		if manifests[disk] == nil {
			broken[id] = fmt.Sprintf("it pairs with disk snapshot %s, which has no manifest", disk)
		} else if own := broken[disk]; own != "" {
			broken[id] = fmt.Sprintf("it pairs with disk snapshot %s, which is not whole", disk)
		}
	}
	for id := range broken {
		stats.Broken = append(stats.Broken, id)
	}
	if err := markChains(needed, chains); err != nil {
		return stats, fmt.Errorf("collect: %w", err)
	}
	// Keep a PurposeMemory snapshot ONLY while the run's newest record names it
	// AND its paired disk snapshot is kept (§4.4).
	for id, m := range manifests {
		if m.purpose != PurposeMemory {
			continue
		}
		if recDisk, ok := liveMemory[id]; ok && m.diskSnapshot != "" && recDisk == m.diskSnapshot && needed[m.diskSnapshot] {
			needed[id] = true
		}
	}
	for id := range manifests {
		if needed[id] {
			stats.Kept++
		}
	}
	// What nothing refers to and has been seen so for grace is due.
	// Everything else that has a manifest stays, and so does whatever it
	// builds on: marked again from the ones that are merely not due yet.
	due := map[string]bool{}
	for id, entry := range snapshots {
		if manifests[id] == nil {
			delete(s.unreferenced, id)
			continue
		}
		if needed[id] {
			delete(s.unreferenced, id)
			continue
		}
		first, seen := s.unreferenced[id]
		if !seen {
			first = now
			s.unreferenced[id] = now
		}
		modified := entry.manifest.LastModified
		if old(first) && !modified.IsZero() && old(modified) && entry.condemned == nil && !protected[id] {
			due[id] = true
		} else {
			needed[id] = true
		}
	}
	if err := markChains(needed, chains); err != nil {
		return stats, fmt.Errorf("collect: %w", err)
	}
	for id := range due {
		if needed[id] {
			delete(due, id)
		}
	}
	// Condemning a disk snapshot condemns its paired PurposeMemory image in the
	// same round (§4.4), as long as the memory image is not protected by a pin
	// or already condemned, and not referenced by a live record.
	for id, m := range manifests {
		if m.purpose != PurposeMemory || m.diskSnapshot == "" {
			continue
		}
		if due[m.diskSnapshot] && !protected[id] && snapshots[id].condemned == nil {
			if _, live := liveMemory[id]; !live {
				delete(needed, id)
				due[id] = true
			}
		}
	}
	for id := range s.unreferenced {
		if snapshots[id] == nil {
			delete(s.unreferenced, id)
		}
	}
	sort.Strings(stats.Broken)
	for _, id := range stats.Broken {
		s.log.Error("a snapshot in remote storage is not whole and cannot be restored", "snapshot", id, "why", broken[id], "purpose", manifests[id].purpose, "referenced", needed[id])
	}

	// Chunks no manifest names, by upload attempt. Those a condemned
	// copy names are not among them: they are the snapshot's own until
	// its collection has decided.
	type attemptRef struct{ id, attempt string }
	var doomedAttempts []attemptRef
	for id, entry := range snapshots {
		if vanished[id] {
			continue
		}
		// A snapshot that is due is no exception: the chunks its manifest
		// names go with it below, and any other attempt under its name
		// is aged here like under any other.
		manifest := manifests[id]
		var condemnedAttempt string
		if condemned := condemnations[id]; condemned != nil {
			condemnedAttempt = condemned.summary.attempt
		}
		for attempt, info := range entry.attempts {
			if (manifest != nil && attempt == manifest.attempt) || attempt == condemnedAttempt {
				continue
			}
			if entry.condemned != nil && manifest != nil {
				// A leftover condemned copy may name an attempt the
				// manifest does not: kept until the copy goes.
				continue
			}
			name := id + "/" + attempt
			watched[name] = true
			seen, known := s.garbage[name]
			if !known || seen.count != info.count || seen.bytes != info.bytes {
				// New, or still growing: an upload in flight.
				seen = observation{first: now, count: info.count, bytes: info.bytes}
				s.garbage[name] = seen
			}
			if info.undated {
				stats.Undated++
				continue
			}
			if old(seen.first) && old(info.newest) {
				doomedAttempts = append(doomedAttempts, attemptRef{id, attempt})
			}
		}
	}
	for name := range s.garbage {
		if !watched[name] {
			delete(s.garbage, name)
		}
	}
	if stats.Undated > 0 {
		s.log.Warn("remote storage gives no readable modification time for some objects; chunks no manifest names are not collected there", "attempts", stats.Undated)
	}
	if stats.Foreign > 0 {
		s.log.Warn("objects under this daemon's prefix are not its own, and are left alone; is another fleet's prefix inside this one?", "objects", stats.Foreign)
	}

	// Snapshots that are due go only if nothing written since this round
	// looked refers to them: a manifest or a record written since may be
	// the first thing to build on one of them (spare). And then only by
	// the two-phase delete (condemn).
	if len(due) > 0 && len(vanished) > 0 {
		stats.Deferred = true
	}
	looked := s.now()
	if len(due) > 0 && !stats.Deferred {
		spared, settled, err := s.spare(ctx, seenRuns, manifests, seenPins, due)
		if err != nil {
			return stats, err
		}
		if !settled {
			stats.Deferred = true
		} else if spared > 0 {
			stats.Spared = spared
			s.log.Info("remote storage changed during this collection; snapshots that were due and are referred to now are kept", "snapshots", spared)
		}
	}
	if stats.Deferred {
		s.log.Info("remote storage changed during this collection in a way that could not be read; snapshots that were due are left for the next", "snapshots", len(due))
	} else if len(due) > 0 {
		if err := s.condemn(ctx, due, manifests, chains, doomedPin, looked, grace, &stats); err != nil {
			return stats, err
		}
	}

	// A condemnation another collection left behind (it crashed, or was
	// stopped for longer than the grace): put back whatever may still be
	// wanted, finish deleting what is already in pieces.
	//
	// And one another collection is deciding about right now, if
	// something that stays builds on it (a record, or a manifest that is
	// not due): it is put back at once, not a grace later.
	var stale []string
	for id, condemned := range condemnations {
		if condemned.stale || (needed[id] && condemned.earlyAged) {
			stale = append(stale, id)
		}
	}
	sort.Strings(stale)
	for _, id := range stale {
		condemned := condemnations[id]
		if s.stalled(now, grace) {
			// This round is old: what it saw of these copies may no longer
			// be so. The next round looks again.
			break
		}
		// Still the copy this round watched? A collection that has put
		// it back and condemned it again since, or finished it, is not
		// to be undone on an old view.
		current, err := s.objects.Head(ctx, s.condemnedKey(id))
		if errors.Is(err, s3.ErrNotFound) {
			continue
		}
		if err != nil {
			return stats, fmt.Errorf("collect: condemned copy of %s: %w", id, err)
		}
		if !sameTime(current.LastModified, condemned.modified) || current.Size != int64(len(condemned.raw)) {
			continue
		}
		if !condemned.stale {
			s.log.Warn("a snapshot being condemned is referred to; its manifest is put back", "snapshot", id)
			if err := s.restoreCondemned(ctx, id, condemned.raw); err != nil {
				return stats, err
			}
			stats.Restored++
			continue
		}
		whole := s.checkChunks(ctx, condemned.manifest)
		if whole != nil && !errors.Is(whole, ErrIncomplete) {
			return stats, fmt.Errorf("collect: condemned snapshot %s: %w", id, whole)
		}
		if whole == nil || needed[id] || pinned[id] || stats.Deferred {
			s.log.Warn("a condemned snapshot was left undecided by a collection that did not finish; its manifest is put back", "snapshot", id, "referenced", needed[id], "pinned", pinned[id])
			if err := s.restoreCondemned(ctx, id, condemned.raw); err != nil {
				return stats, err
			}
			stats.Restored++
			continue
		}
		// Chunks already gone: the collection that condemned it had
		// decided, and nothing could have been built on it since.
		count, size, err := s.deleteUnder(ctx, s.attemptPrefix(id, condemned.summary.attempt))
		stats.Objects += count
		stats.Bytes += size
		if err != nil {
			return stats, err
		}
		if err := s.objects.Delete(ctx, s.condemnedKey(id)); err != nil {
			return stats, err
		}
		stats.Markers++
		stats.Snapshots++
	}

	for _, doomed := range doomedAttempts {
		deleted, count, size, err := s.deleteUnnamedAttempt(ctx, doomed.id, doomed.attempt)
		stats.Objects += count
		stats.Bytes += size
		if err != nil {
			return stats, fmt.Errorf("collect: %w", err)
		}
		if deleted {
			delete(s.garbage, doomed.id+"/"+doomed.attempt)
		}
	}
	// Condemned copies beside a manifest, and pins, once watched for the
	// grace. Each pin by the name that was watched: a pin is never
	// written twice under one name.
	for _, listed := range leftovers {
		// Still the copy that was watched? A collection that condemned
		// the snapshot afresh since has written a new one.
		current, err := s.objects.Head(ctx, listed.Key)
		if errors.Is(err, s3.ErrNotFound) {
			continue
		}
		if err != nil {
			return stats, err
		}
		// (A listing without readable times leaves only the size to go
		// by; deleting a copy beside a manifest is safe either way.)
		if (!listed.LastModified.IsZero() && !sameTime(current.LastModified, listed.LastModified)) || current.Size != listed.Size {
			continue
		}
		if err := s.objects.Delete(ctx, listed.Key); err != nil {
			return stats, err
		}
		delete(s.garbage, strings.TrimPrefix(listed.Key, snapPrefix))
		stats.Markers++
	}
	deleted, err := s.deleteKeys(ctx, doomedPins)
	for _, key := range deleted {
		delete(s.garbage, strings.TrimPrefix(key, snapPrefix))
	}
	stats.Markers += len(deleted)
	if err != nil {
		return stats, err
	}
	// Records one at a time and in order: see above.
	for _, object := range doomedRecords {
		if err := s.objects.Delete(ctx, object.Key); err != nil {
			return stats, err
		}
		stats.Objects++
		stats.Bytes += object.Size
	}
	return stats, nil
}

// errCondemnSurpassed: the manifest a collection copied was written again
// or removed before the collection's delete reached the bucket, which the
// delete's own condition (If-Match) said.
var errCondemnSurpassed = errors.New("the manifest was replaced or removed since the collection copied it")

// readManifestWith is a manifest's bytes with the ETag the service gives
// them, where the store has `If-Match` on a delete: the ETag is what
// makes the next delete of it conditional. Without that condition, the
// plain read.
func (s *Store) readManifestWith(ctx context.Context, id string) ([]byte, string, error) {
	if !s.conditionalDeleteMatch {
		raw, err := s.objects.Get(ctx, s.manifestKey(id), maxSmallObject)
		return raw, "", err
	}
	return s.objects.GetWithETag(ctx, s.manifestKey(id), maxSmallObject)
}

// deleteCondemned removes the manifest of a snapshot this collection
// copied. Where the service has `If-Match` on a delete, it goes only while
// it is still the very bytes that were copied (etag, of the read that gave
// them): one written again in between — a re-upload, a repair's
// replacement, a re-key's swap — is errCondemnSurpassed, and is left whole.
// A 404 is treated as deleted (not surpassed): a retried conditional delete
// whose first attempt already landed returns 404, so step 2's pin check
// must still decide whether to put the manifest back. Without the
// condition, the delete is unconditional, as it always was.
func (s *Store) deleteCondemned(ctx context.Context, id, etag string) error {
	if !s.conditionalDeleteMatch || etag == "" {
		return s.objects.Delete(ctx, s.manifestKey(id))
	}
	err := s.objects.DeleteIfMatch(ctx, s.manifestKey(id), etag)
	if errors.Is(err, s3.ErrPreconditionFailed) {
		return errCondemnSurpassed
	}
	if errors.Is(err, s3.ErrNotFound) {
		return nil
	}
	return err
}

// condemn deletes the snapshots that are due by the two-phase delete:
//
//  1. Each due snapshot's manifest is copied to "condemned" (a write that
//     only one collection can make, on a service with conditional
//     writes), read again to be sure it is still the one decided on, and
//     deleted. From here on every Verify of the snapshot fails.
//
//     The copy is written BEFORE the manifest is read again, and the
//     order is pinned by a test: a re-key's swap (design, section 5) looks
//     for the copy when it finds the manifest gone. And the delete is
//     `If-Match` on the ETag of the bytes copied, where the service has
//     it: a manifest written again in between — an upload sent the
//     snapshot again, a repair replaced it — stays whole, and the copy of
//     what no longer stands is removed. Without the condition the fresh
//     manifest was deleted and the old one put back on the upload's pin
//     (AUDIT_OPEN.md, rows 12b, 13 and 13b).
//
//  2. The prefix of each is listed. The listing must show this
//     collection's own two writes (the copy there, the manifest gone);
//     one that does not is behind, and nothing is concluded from it. Any
//     pin that this round did not itself find aged means an upload may
//     have checked the snapshot and be building on it: the manifest is
//     put back, and the manifest of everything the snapshot builds on
//     that this round condemned too.
//
//  3. If more than half the grace has passed since the round's last look
//     at the bucket (looked), every condemned manifest is put back: a pin
//     is only certain to stand for the grace after it was written, and a
//     collection that was stopped in between cannot tell what it missed.
//     The same is asked again before each snapshot's chunks are deleted:
//     the deletions themselves take time. "Passed" is by the monotonic
//     clock or by the wall clock, whichever says more (a suspended
//     machine's monotonic clock stands still), and a wall clock that went
//     backwards counts as passed.
//
//  4. Of the rest, the chunks the manifest named are deleted, and then
//     the condemned copy: a collection that dies in between leaves a copy
//     whose chunks are in pieces, which a later round finishes.
func (s *Store) condemn(ctx context.Context, due map[string]bool, manifests, chains map[string]*summary, doomedPin map[string]bool, looked time.Time, grace time.Duration, stats *CollectStats) error {
	ids := make([]string, 0, len(due))
	for id := range due {
		ids = append(ids, id)
	}
	// Deepest first, so that a batch that holds a snapshot also holds
	// every due snapshot built on it: a parent never goes in a round
	// that leaves its due child standing on nothing.
	depth := func(id string) int {
		hops := 0
		for parent := chains[id].parent; parent != "" && chains[parent] != nil && hops <= maxChainWalk; parent = chains[parent].parent {
			hops++
		}
		return hops
	}
	depths := make(map[string]int, len(ids))
	for _, id := range ids {
		depths[id] = depth(id)
	}
	sort.Slice(ids, func(i, j int) bool {
		if depths[ids[i]] != depths[ids[j]] {
			return depths[ids[i]] > depths[ids[j]]
		}
		return ids[i] < ids[j]
	})
	// Every snapshot condemned is listed before any is deleted, and the
	// round must decide within half the grace: a round that condemned
	// thousands would put them all back, every round, for good. The rest
	// wait for the next round.
	batch := s.CondemnBatch
	if batch <= 0 {
		batch = DefaultCondemnBatch
	}
	if len(ids) > batch {
		ids = ids[:batch]
	}
	condemned := map[string][]byte{}
	written := map[string]s3.Object{}
	keep := map[string]bool{}
	finished := false
	defer func() {
		if finished {
			return
		}
		// Cut short: whatever was condemned and not decided is put back.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		for id, raw := range condemned {
			if err := s.restoreCondemned(cleanup, id, raw); err != nil {
				s.log.Error("a condemned snapshot's manifest could not be put back; a later collection does", "snapshot", id, "error", err)
			}
		}
	}()
	for _, id := range ids {
		raw, etag, err := s.readManifestWith(ctx, id)
		if errors.Is(err, s3.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if manifest, err := s.parseManifest(id, raw); err != nil || manifest.Attempt != manifests[id].attempt {
			continue // not the manifest this round decided on
		}
		// The copy first, of exactly the bytes read...
		err = s.objects.Put(ctx, s.condemnedKey(id), raw, s3.PutOptions{IfAbsent: s.conditional, ContentType: "application/json"})
		if errors.Is(err, s3.ErrPreconditionFailed) {
			// Another collection condemned it first, or one left its
			// copy behind: not this round's.
			continue
		}
		if err != nil {
			return err
		}
		// What this round's copy looks like, so that the check before
		// its chunks go can tell it from a copy another collection
		// wrote since (a put-back and a fresh condemnation).
		mine, err := s.objects.Head(ctx, s.condemnedKey(id))
		if errors.Is(err, s3.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		// ...and only now is the manifest read again. This order is
		// load-bearing (see step 1): a copy already stands when the
		// second read sees the manifest changed or gone.
		again, err := s.objects.Get(ctx, s.manifestKey(id), maxSmallObject)
		if err != nil || !bytes.Equal(again, raw) {
			// Written again since it was read: not what was decided on.
			if err != nil && !errors.Is(err, s3.ErrNotFound) {
				return err
			}
			_ = s.objects.Delete(ctx, s.condemnedKey(id))
			continue
		}
		written[id] = mine
		condemned[id] = raw
		if err := s.deleteCondemned(ctx, id, etag); err != nil {
			if errors.Is(err, errCondemnSurpassed) {
				// Replaced between the second read and the delete (412):
				// what stands is not this round's decision, and the copy
				// of what no longer stands goes. Nothing of the snapshot
				// is this round's to delete.
				delete(condemned, id)
				delete(written, id)
				_ = s.objects.Delete(ctx, s.condemnedKey(id))
				continue
			}
			return err
		}
	}
	for id := range condemned {
		sawCopy, sawManifest, pins := false, false, 0
		prefix := s.snapshotPrefix(id)
		err := s.objects.Walk(ctx, prefix, func(object s3.Object) error {
			switch name := strings.TrimPrefix(object.Key, prefix); {
			case name == condemnedName:
				sawCopy = true
			case name == "manifest":
				sawManifest = true
			case strings.HasPrefix(name, pinDir+"/") && !doomedPin[object.Key]:
				pins++
			}
			return nil
		})
		if err != nil {
			return err
		}
		switch {
		case !sawCopy || sawManifest:
			s.log.Warn("the listing after a condemnation does not show it; the manifest is put back", "snapshot", id, "copyListed", sawCopy, "manifestListed", sawManifest)
			keep[id] = true
		case pins > 0:
			s.log.Info("a condemned snapshot was pinned by an upload; its manifest is put back", "snapshot", id, "pins", pins)
			keep[id] = true
		}
	}
	if s.stalled(looked, grace) {
		s.log.Warn("a collection took more than half the grace between its last look and its decision; every snapshot it condemned is put back", "condemned", len(condemned))
		for id := range condemned {
			keep[id] = true
		}
	}
	// Everything a snapshot that stays builds on (or a memory image pairs with) stays.
	for id := range maps.Clone(keep) {
		if c := chains[id]; c != nil && c.diskSnapshot != "" {
			if _, ok := condemned[c.diskSnapshot]; ok {
				keep[c.diskSnapshot] = true
			}
		}
	}
	for id := range maps.Clone(keep) {
		hops := 0
		for parent := chains[id].parent; parent != "" && chains[parent] != nil && hops <= maxChainWalk; parent = chains[parent].parent {
			hops++
			if _, ok := condemned[parent]; ok {
				keep[parent] = true
			}
		}
	}
	for id := range keep {
		raw, ok := condemned[id]
		if !ok {
			continue
		}
		if err := s.restoreCondemned(ctx, id, raw); err != nil {
			return err
		}
		delete(condemned, id)
		stats.Restored++
	}
	for _, id := range ids {
		raw, ok := condemned[id]
		if !ok {
			continue
		}
		if s.stalled(looked, grace) {
			// The deletions so far took the round past half the grace: a
			// pin written since the listing may already have been aged
			// out by another collection, and another collection may have
			// found this copy stale and put the manifest back for an
			// upload to build on. What is left is put back, by the same
			// rule as step 6, before each snapshot and not once.
			s.log.Warn("a collection's deletions took it past half the grace; the snapshots it had not deleted yet are put back", "snapshot", id)
			if err := s.restoreCondemned(ctx, id, raw); err != nil {
				return err
			}
			delete(condemned, id)
			stats.Restored++
			continue
		}
		// Still this round's condemnation? Another collection that
		// finished or put it back has removed the copy; an upload that
		// found no manifest has written a fresh one. Either way the
		// chunks are not this round's to delete.
		if current, err := s.objects.Head(ctx, s.condemnedKey(id)); errors.Is(err, s3.ErrNotFound) {
			s.log.Warn("a condemned snapshot's copy is gone before its chunks were deleted; left to whoever took it", "snapshot", id)
			delete(condemned, id)
			continue
		} else if err != nil {
			return err
		} else if !sameTime(current.LastModified, written[id].LastModified) || current.Size != written[id].Size {
			s.log.Warn("a condemned snapshot's copy was written again by another collection before its chunks were deleted; left to it", "snapshot", id)
			delete(condemned, id)
			continue
		}
		if _, err := s.objects.Head(ctx, s.manifestKey(id)); err == nil {
			s.log.Warn("a condemned snapshot has a manifest again; it is left standing", "snapshot", id)
			if err := s.restoreCondemned(ctx, id, raw); err != nil {
				return err
			}
			delete(condemned, id)
			stats.Restored++
			continue
		} else if !errors.Is(err, s3.ErrNotFound) {
			return err
		}
		// From here a failure leaves the copy and chunks in pieces,
		// which a later round finishes; it is not put back.
		delete(condemned, id)
		stats.Snapshots++
		stats.Objects++ // the manifest
		count, size, err := s.deleteUnder(ctx, s.attemptPrefix(id, manifests[id].attempt))
		stats.Objects += count
		stats.Bytes += size + int64(len(raw))
		if err != nil {
			return err
		}
		if err := s.objects.Delete(ctx, s.condemnedKey(id)); err != nil {
			return err
		}
		stats.Markers++
		delete(s.unreferenced, id)
	}
	finished = true
	return nil
}

// sameTime compares a HEAD's Last-Modified with a listing's: HTTP dates
// are whole seconds, listings often carry milliseconds. Two writes of
// the same size within about a second are not told apart; the cost is a
// put-back acted on by a later round.
func sameTime(head, listed time.Time) bool {
	// Within a second either way: some services round Last-Modified to
	// the nearest second rather than truncating it.
	difference := head.Truncate(time.Second).Sub(listed.Truncate(time.Second))
	return difference >= -time.Second && difference <= time.Second
}

// stalled reports whether half the grace or more has passed since since,
// by either clock (see condemn, step 3). With no grace nothing stalls.
func (s *Store) stalled(since time.Time, grace time.Duration) bool {
	now := s.now()
	return pastHalfGrace(now.Sub(since), now.Round(0).Sub(since.Round(0)), grace)
}

// pastHalfGrace decides on the time elapsed by the monotonic clock and by
// the wall clock: either one at half the grace is enough, and a wall
// clock that stepped backwards cannot be trusted to say it is not.
func pastHalfGrace(monotonic, wall time.Duration, grace time.Duration) bool {
	if grace <= 0 {
		return false
	}
	return monotonic >= grace/2 || wall >= grace/2 || wall < 0
}

// restoreCondemned puts a condemned snapshot's manifest back and then
// deletes the condemned copy. A manifest that is there by then (an
// upload of the same snapshot wrote one) is left as it is: on a service
// with conditional writes the write is refused, and on one without, the
// manifest is looked for first.
func (s *Store) restoreCondemned(ctx context.Context, id string, raw []byte) error {
	present := false
	if !s.conditional {
		if _, err := s.objects.Head(ctx, s.manifestKey(id)); err == nil {
			present = true
		} else if !errors.Is(err, s3.ErrNotFound) {
			return err
		}
	}
	if !present {
		err := s.objects.Put(ctx, s.manifestKey(id), raw, s3.PutOptions{IfAbsent: s.conditional, ContentType: "application/json"})
		if err != nil && !errors.Is(err, s3.ErrPreconditionFailed) {
			return fmt.Errorf("put back the manifest of condemned snapshot %s: %w", id, err)
		}
	}
	if err := s.objects.Delete(ctx, s.condemnedKey(id)); err != nil {
		return fmt.Errorf("condemned snapshot %s: its manifest is back, its copy not deleted: %w", id, err)
	}
	return nil
}

// spare lists the bucket again and takes out of due every snapshot that
// something written since this round looked now refers to: the snapshot
// a record names that is new or has moved on, a manifest that was not
// there before, a pin that was not there before, and all that any of
// those builds on. A snapshot another collection has condemned since is
// left to it. It reports how many it took out. settled is false when
// what changed could not be read (a manifest listed and gone again):
// nothing is deleted on such a view.
//
// Only what is new is read. A fleet is never still for the length of a
// collection, and a round that gave up on every change in the bucket,
// related or not, would never delete a snapshot at all — which keeps,
// for good, the disks of runs their owners destroyed.
func (s *Store) spare(ctx context.Context, runs map[string]uint64, manifests map[string]*summary, seenPins map[string]bool, due map[string]bool) (spared int, settled bool, err error) {
	again, err := s.Runs(ctx)
	if err != nil {
		return 0, false, err
	}
	fresh := map[string]bool{}
	for id, generation := range again {
		if seen, known := runs[id]; known && seen == generation {
			continue
		}
		record, _, err := s.readRecordPublic(ctx, id, generation)
		if errors.Is(err, s3.ErrNotFound) {
			return 0, false, nil
		}
		if err != nil {
			return 0, false, fmt.Errorf("collect: record of %s: %w", id, err)
		}
		if record.State != RecordDestroyed && record.Snapshot != "" {
			fresh[record.Snapshot] = true
			if record.MemorySnapshot != "" {
				fresh[record.MemorySnapshot] = true
			}
		}
	}
	var added []string
	prefix := s.prefix + "snap/"
	err = s.objects.Walk(ctx, prefix, func(object s3.Object) error {
		rest, ok := strings.CutPrefix(object.Key, prefix)
		if !ok {
			return nil
		}
		id, name, ok := strings.Cut(rest, "/")
		if !ok || !validID(id) {
			return nil
		}
		switch {
		case name == "manifest" && manifests[id] == nil:
			added = append(added, id)
		case strings.HasPrefix(name, pinDir+"/") && !seenPins[object.Key]:
			fresh[id] = true
		case name == condemnedName && due[id]:
			fresh[id] = true
		}
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	now := maps.Clone(manifests)
	for _, id := range added {
		manifest, _, err := s.Manifest(ctx, id)
		if errors.Is(err, ErrNoSnapshot) {
			return 0, false, nil
		}
		if err != nil {
			return 0, false, fmt.Errorf("collect: %w", err)
		}
		now[id] = &summary{parent: manifest.Parent, purpose: manifest.Purpose, attempt: manifest.Attempt,
			diskSnapshot: manifest.DiskSnapshot, chunks: len(manifest.Chunks), stored: manifest.StoredBytes}
		fresh[id] = true
	}
	for id := range maps.Clone(fresh) {
		if m := now[id]; m != nil && m.diskSnapshot != "" {
			fresh[m.diskSnapshot] = true
		}
	}
	if err := markChains(fresh, now); err != nil {
		return 0, false, fmt.Errorf("collect: %w", err)
	}
	for id := range fresh {
		if due[id] {
			delete(due, id)
			spared++
		}
	}
	return spared, true, nil
}

// deleteUnnamedAttempt deletes the chunks of one upload attempt ONLY after
// re-reading both the snapshot's manifest and any condemned copy and proving
// neither names attempt. Shared by Collect and re-key step 6 (design §5).
func (s *Store) deleteUnnamedAttempt(ctx context.Context, id, attempt string) (deleted bool, count int, bytes int64, err error) {
	current, _, err := s.Manifest(ctx, id)
	if err != nil && !errors.Is(err, ErrNoSnapshot) {
		return false, 0, 0, err
	}
	if err == nil && current.Attempt == attempt {
		return false, 0, 0, nil
	}
	if raw, err := s.objects.Get(ctx, s.condemnedKey(id), maxSmallObject); err == nil {
		if condemned, err := s.parseManifest(id, raw); err != nil || condemned.Attempt == attempt {
			return false, 0, 0, nil
		}
	} else if !errors.Is(err, s3.ErrNotFound) {
		return false, 0, 0, err
	}
	count, bytes, err = s.deleteUnder(ctx, s.attemptPrefix(id, attempt))
	if err != nil {
		return false, count, bytes, err
	}
	return true, count, bytes, nil
}

// recordSupersededByKey reports whether stored (generation newest-1 of a run)
// is protected by a different hold key or envelope version than newest: when
// true, Collect deletes newest-1 rather than keeping it so a re-key or
// running-run key rotation leaves nothing in the bucket under the old key.
func (s *Store) recordSupersededByKey(id string, generation uint64, stored []byte, newest *Record) bool {
	version, err := InspectEnvelopeVersion(stored)
	if err != nil {
		return false
	}
	if version == envelopeVersion {
		// Previous generation was v1 while newest is v2: collect it.
		return newest.v2
	}
	if version != EnvelopeVersionV2 || !newest.v2 {
		// Never treat a v2 -> v1 downgrade as superseded.
		return false
	}
	opened, err := OpenPublicV2(s.keys, kindRecord, recordName(id, generation), stored)
	if err != nil || !opened.HasSealed || opened.Record() == nil {
		return false
	}
	prevKID := opened.Record().KID
	if newest.KID != "" && prevKID != newest.KID {
		return true
	}
	// Also collect when TKVersion changed (rewrap pass retired an old TK version).
	if opened.WrappedKey != "" && newest.WrappedKey != "" {
		prevParsed, err1 := ParseWrappedHoldKey(opened.WrappedKey)
		newestParsed, err2 := ParseWrappedHoldKey(newest.WrappedKey)
		if err1 == nil && err2 == nil && prevParsed.TKVersion != newestParsed.TKVersion {
			return true
		}
	}
	return false
}

// DeleteOlderRecords deletes every generation < keepGen of runID after
// confirming keepGen still stands as the newest generation (oldest first).
// Used by re-key step 7 and running-run key push so earlier generations sealed
// under the old hold key are promptly removed from the bucket.
func (s *Store) DeleteOlderRecords(ctx context.Context, runID string, keepGen uint64) error {
	if keepGen <= 1 {
		return nil
	}
	prefix := s.prefix + "run/" + runID + "/"
	var older []uint64
	var newest uint64
	err := s.objects.Walk(ctx, prefix, func(object s3.Object) error {
		id, gen, ok := s.parseRecordKey(object.Key)
		if !ok || id != runID {
			return nil
		}
		if gen > newest {
			newest = gen
		}
		if gen < keepGen {
			older = append(older, gen)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if newest < keepGen {
		return fmt.Errorf("%w: run %s newest generation is %d, expected at least %d", ErrConflict, runID, newest, keepGen)
	}
	sort.Slice(older, func(i, j int) bool { return older[i] < older[j] })
	for _, gen := range older {
		if err := s.objects.Delete(ctx, s.recordKey(runID, gen)); err != nil && !errors.Is(err, s3.ErrNotFound) {
			return err
		}
	}
	return nil
}
