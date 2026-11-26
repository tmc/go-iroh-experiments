package torrentiroh

import "time"

// A Policy holds the local limits a client applies to remote input. Every
// field is local: no tracker, peer, or manifest can raise a limit.
//
// The zero Policy is not usable; start from [DefaultPolicy].
type Policy struct {
	// MaxTotalSize is the largest torrent this client will download. A
	// manifest claiming more is rejected before anything is fetched.
	MaxTotalSize uint64

	// MaxPeers bounds how many providers are tracked for one torrent.
	MaxPeers int

	// MaxRequestsPerPeer bounds concurrent piece requests to one peer.
	MaxRequestsPerPeer int

	// MaxConcurrentRequests bounds concurrent piece requests overall.
	MaxConcurrentRequests int

	// MaxPieceAttempts bounds how many providers are tried for one piece
	// before the download fails.
	MaxPieceAttempts int

	// RequestTimeout bounds one piece request.
	RequestTimeout time.Duration

	// TrackerTTL is the announcement lifetime a tracker is assumed to
	// apply. Announcements are refreshed at a third of it.
	TrackerTTL time.Duration

	// MinPeerScore and MaxPeerScore bound the local, non-authoritative
	// score a peer accumulates. Scores never leave the process.
	MinPeerScore int
	MaxPeerScore int
}

// DefaultPolicy returns the limits used when a caller has no opinion.
func DefaultPolicy() Policy {
	return Policy{
		MaxTotalSize:          64 << 30,
		MaxPeers:              64,
		MaxRequestsPerPeer:    4,
		MaxConcurrentRequests: 16,
		MaxPieceAttempts:      8,
		RequestTimeout:        30 * time.Second,
		TrackerTTL:            30 * time.Minute,
		MinPeerScore:          -8,
		MaxPeerScore:          8,
	}
}

// withDefaults fills unset fields from DefaultPolicy so a caller can override
// one limit without restating the rest.
func (p Policy) withDefaults() Policy {
	d := DefaultPolicy()
	if p.MaxTotalSize == 0 {
		p.MaxTotalSize = d.MaxTotalSize
	}
	if p.MaxPeers <= 0 {
		p.MaxPeers = d.MaxPeers
	}
	if p.MaxRequestsPerPeer <= 0 {
		p.MaxRequestsPerPeer = d.MaxRequestsPerPeer
	}
	if p.MaxConcurrentRequests <= 0 {
		p.MaxConcurrentRequests = d.MaxConcurrentRequests
	}
	if p.MaxPieceAttempts <= 0 {
		p.MaxPieceAttempts = d.MaxPieceAttempts
	}
	if p.RequestTimeout <= 0 {
		p.RequestTimeout = d.RequestTimeout
	}
	if p.TrackerTTL <= 0 {
		p.TrackerTTL = d.TrackerTTL
	}
	if p.MinPeerScore >= 0 {
		p.MinPeerScore = d.MinPeerScore
	}
	if p.MaxPeerScore <= 0 {
		p.MaxPeerScore = d.MaxPeerScore
	}
	return p
}

// AnnounceInterval returns how often a client refreshes its tracker
// announcements: a third of the assumed tracker lifetime, so two refreshes may
// be lost before an announcement expires.
func (p Policy) AnnounceInterval() time.Duration { return p.withDefaults().TrackerTTL / 3 }
