package model

// Dependency records a direct source reference, even when its pin generates
// no finding. Status describes the requested target at the consumed revision.
type Dependency struct {
	Repo       Repo   `json:"repo"`
	Lock       string `json:"lock"` // Caller inventory only. A file can exist without reaching an init.
	Path       string `json:"path"`
	Line       int    `json:"line"`
	Kind       string `json:"kind"`
	Platform   string `json:"platform"`
	Source     string `json:"source"`
	File       string `json:"file"`
	Ref        string `json:"ref"`
	DefaultRef string `json:"default_ref,omitempty"`
	Commit     string `json:"commit,omitempty"`
	Status     string `json:"status"`
}
