package model

import (
	"path"
	"strings"
)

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
	RootHints         RootHints
	Missing           []string
	Reason, Recovered string
}

// IgnoredDir excludes generated content from both input selection and root hints.
func IgnoredDir(name string) bool {
	switch name {
	case ".git", ".terraform", ".terragrunt-cache", "node_modules":
		return true
	}
	return false
}

// RootHints records only the directories containing Terraform inputs or
// state. Their names and contents must stay out of the selected file set.
type RootHints map[string]bool

func (h *RootHints) Note(file string) bool {
	name := path.Base(file)
	if !strings.HasSuffix(name, ".tfvars") && !strings.HasSuffix(name, ".tfvars.json") &&
		!strings.HasSuffix(name, ".tfstate") && !strings.HasSuffix(name, ".tfstate.backup") {
		return false
	}
	for dir := range strings.SplitSeq(path.Dir(file), "/") {
		if IgnoredDir(dir) {
			return false
		}
	}
	if *h == nil {
		*h = make(RootHints)
	}
	(*h)[path.Dir(file)] = true
	return true
}
