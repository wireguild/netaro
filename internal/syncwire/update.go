package syncwire

import "uuid"

const UpdateHeader = "Netaro-Update"

type Update struct {
	ID                 uuid.UUID
	Tag, Digest, Phase string
}

type UpdateStatus struct {
	Arch          string
	ID            uuid.UUID
	Digest, Phase string
}

const (
	UpdateWaiting      = "waiting"
	UpdateDownload     = "download"
	UpdateActivate     = "activate"
	UpdateCommit       = "commit"
	UpdatePaused       = "paused"
	UpdateStopped      = "stopped"
	UpdateFailed       = "failed"
	UpdateUnsupported  = "unsupported"
	UpdateTrial        = "trial"
	UpdateReady        = "ready"
	UpdateIncompatible = "incompatible"
	UpdateRollback     = "rollback"
	UpdateHealthy      = "healthy"
	UpdateDone         = "done"
	UpdateConflict     = "conflict"
	UpdateTimeout      = "timeout"
	UpdateDownloading  = "downloading"
)
