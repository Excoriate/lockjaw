package model

// Candidate is an inventory row before selection or a commit-pinned read.
type Candidate struct {
	Repo                            Repo
	Head                            string
	Archived, Disabled, Empty, Fork bool
	Topics                          []string
}

// Snapshot owns its files until extraction. Paths use forward slashes.
type Snapshot struct {
	Repo              Repo
	Commit            string
	Files             map[string][]byte
	Missing           []string
	Reason, Recovered string
}
