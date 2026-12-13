package extract

import (
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/go-version"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// Classify returns exactly one Terraform constraint class. Parse before
// inspecting operators so a malformed upper bound cannot lower severity.
func Classify(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "MISSING"
	}
	if _, err := version.NewConstraint(s); err != nil {
		return "INVALID"
	}
	terms := strings.Split(s, ",")
	if len(terms) == 1 {
		switch {
		case strings.HasPrefix(s, "~>"):
			core, _, _ := strings.Cut(s, "-")
			core, _, _ = strings.Cut(core, "+")
			if strings.Count(core, ".") >= 2 {
				return "PATCH_FLOAT"
			}
			return "MINOR_FLOAT"
		case !strings.ContainsAny(s[:1], "<>!"):
			return "EXACT"
		}
	}
	onlyExclusions := true
	for _, term := range terms {
		term = strings.TrimSpace(term)
		if !strings.HasPrefix(term, ">") && !strings.HasPrefix(term, "!=") {
			return "RANGE_CAPPED"
		}
		if !strings.HasPrefix(term, "!=") {
			onlyExclusions = false
		}
	}
	if onlyExclusions {
		return "EXCLUSION_ONLY"
	}
	return "UNBOUNDED"
}

func Address(source, name string) string {
	if source == "" {
		source = "hashicorp/" + name
	}
	if strings.Count(source, "/") == 1 {
		source = "registry.terraform.io/" + source
	}
	return strings.ToLower(source)
}

var address = regexp.MustCompile(`^[[:alnum:]._-]+(?::[0-9]+)?/[[:alnum:]_-]+/[[:alnum:]_-]+$`)

func (f *Facts) literal(expr hcl.Expression) string {
	v, d := expr.Value(nil)
	if !d.HasErrors() && v.IsKnown() && !v.IsNull() && v.Type() == cty.String {
		return strings.TrimSpace(v.AsString())
	}
	r := expr.Range()
	f.Gap(At{r.Filename, r.Start.Line}, "expression", "HCL value cannot be resolved as a literal string")
	return "${unknown}"
}

func (f *Facts) attr(b *hclsyntax.Body, k string) string {
	if a := b.Attributes[k]; a != nil {
		return f.literal(a.Expr)
	}
	return ""
}

func (f *Facts) hcl(file string, src []byte) {
	h, diag := hclsyntax.ParseConfig(src, file, hcl.InitialPos)
	if diag.HasErrors() {
		at := At{file, 1}
		if r := diag[0].Subject; r != nil {
			at.Line = r.Start.Line
		}
		f.Gap(at, "parse", "invalid HCL syntax")
		return
	}
	d := f.directory(At{file, 1})
	switch path.Base(file) {
	case ".terraform.lock.hcl":
		d.Lock = true
	case "terragrunt.hcl":
		d.Unit = true
		d.At = At{file, 1}
	}
	for _, b := range h.Body.(*hclsyntax.Body).Blocks {
		at := At{file, b.TypeRange.Start.Line}
		switch b.Type {
		case "include":
			if path.Base(file) == "terragrunt.hcl" {
				f.Gap(at, "module", "Terragrunt include may supply inherited configuration")
			}
		case "provider":
			if path.Base(file) == ".terraform.lock.hcl" {
				if len(b.Labels) != 1 || !address.MatchString(Address(b.Labels[0], "")) {
					f.Gap(at, "parse", "invalid provider lock address")
					continue
				}
				v := f.attr(b.Body, "version")
				if _, err := version.NewVersion(v); err != nil {
					f.Gap(at, "parse", "invalid provider lock version")
					continue
				}
				d.Locks = append(d.Locks, Value{at, Address(b.Labels[0], ""), v})
			} else if len(b.Labels) == 1 && strings.HasSuffix(file, ".tf") {
				// A provider configuration is evidence of a possible local-state
				// root. A required_providers declaration alone is not.
				if !d.ProviderConfig && !d.Backend {
					d.At = at
				}
				d.ProviderConfig = true
			}
		case "terraform":
			if path.Base(file) == "terragrunt.hcl" {
				f.module(d, at, "terragrunt", b.Body)
				continue
			}
			if a := b.Body.Attributes["required_version"]; a != nil {
				d.Required = append(d.Required, Value{At{file, a.SrcRange.Start.Line}, "terraform", f.literal(a.Expr)})
			}
			for _, child := range b.Body.Blocks {
				switch child.Type {
				case "backend", "cloud":
					if child.Type == "cloud" || len(child.Labels) == 1 && child.Labels[0] == "remote" {
						kind := "terraform.cloud"
						if child.Type == "backend" {
							kind = "backend remote"
						}
						f.backend(At{file, child.TypeRange.Start.Line}, kind, f.attr(child.Body, "hostname"))
					}
					d.Backend = true
					if !d.Unit {
						d.At = At{file, child.TypeRange.Start.Line}
					}
				case "required_providers":
					for _, name := range slices.Sorted(maps.Keys(child.Body.Attributes)) {
						d.Providers = append(d.Providers, f.provider(child.Body.Attributes[name]))
					}
				}
			}
		case "module":
			if len(b.Labels) == 1 {
				f.module(d, at, b.Labels[0], b.Body)
			}
		case "resource", "data", "ephemeral":
			if len(b.Labels) >= 1 {
				name, _, _ := strings.Cut(b.Labels[0], "_")
				if a := b.Body.Attributes["provider"]; a != nil {
					if tr, ds := hcl.AbsTraversalForExpr(a.Expr); !ds.HasErrors() {
						name = tr.RootName()
					}
				}
				d.Uses = append(d.Uses, Value{at, name, b.Labels[0]})
			}
		}
	}
}

func (f *Facts) provider(a *hclsyntax.Attribute) Provider {
	p := Provider{At: At{a.SrcRange.Filename, a.SrcRange.Start.Line}, Name: a.Name}
	if pairs, diag := hcl.ExprMap(a.Expr); !diag.HasErrors() {
		for _, kv := range pairs {
			switch f.literal(kv.Key) {
			case "source":
				p.Source = f.literal(kv.Value)
			case "version":
				p.Constraint = f.literal(kv.Value)
			}
		}
	} else {
		// The legacy short form is a version, not a source address.
		p.Constraint = f.literal(a.Expr)
	}
	p.Source = Address(p.Source, p.Name)
	if !address.MatchString(p.Source) {
		f.Gap(p.At, "expression", "provider address is invalid or cannot be resolved")
		p.Source = "unknown/" + p.Name
	}
	return p
}

func (f *Facts) module(d *Directory, at At, name string, body *hclsyntax.Body) {
	m := Module{At: at, Name: name, Source: f.attr(body, "source"), Version: f.attr(body, "version")}
	if m.Source == "" {
		f.Gap(at, "module", "module source is absent or inherited")
	}
	if IsGit(m.Source) {
		m.Ref = f.ref(gitRef(at, m.Source))
		// The Ref carries every field needed by the join. Do not retain URL
		// credentials, query parameters or fragments in the facts.
		m.Source = "git::"
		if m.Ref.Platform == "" {
			f.Gap(at, "reference", "git module target is outside supported platforms")
		}
	}
	d.Modules = append(d.Modules, m)
}

func IsGit(s string) bool {
	return strings.HasPrefix(s, "git::") || strings.HasPrefix(s, "github.com/") || strings.HasPrefix(s, "git@") || strings.HasPrefix(s, "https://github.com/")
}

var ident = regexp.MustCompile(`^[[:alnum:]_][[:alnum:]_.-]*$`)
var adoIdent = regexp.MustCompile(`^[[:alnum:]_][[:alnum:]_. -]*$`)

func repoName(platform, name string) bool {
	if platform == "ado" {
		return adoIdent.MatchString(name)
	}
	return ident.MatchString(name)
}

func gitRef(at At, source string) Ref {
	r := Ref{Path: at.Path, Line: at.Line, Kind: "module"}
	s := strings.TrimPrefix(source, "git::")
	for _, host := range []string{"github.com", "ssh.dev.azure.com"} {
		if rest, ok := strings.CutPrefix(s, "git@"+host+":"); ok {
			s = "ssh://" + host + "/" + rest
		}
	}
	if strings.HasPrefix(s, "github.com/") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return r
	}
	r.Raw = u.Query().Get("ref")
	p, sub, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "//")
	r.File = path.Clean(sub)
	parts := strings.Split(strings.TrimSuffix(p, ".git"), "/")
	for _, part := range parts {
		if !adoIdent.MatchString(part) {
			return r
		}
	}
	host := strings.ToLower(u.Host)
	switch {
	case host == "github.com" && len(parts) == 2:
		r.Platform, r.Org, r.Name = "gh", parts[0], parts[1]
	case host == "dev.azure.com" && len(parts) == 4 && parts[2] == "_git":
		r.Platform, r.Org, r.Project, r.Name = "ado", parts[0], parts[1], parts[3]
	case host == "ssh.dev.azure.com" && len(parts) == 4 && parts[0] == "v3":
		r.Platform, r.Org, r.Project, r.Name = "ado", parts[1], parts[2], parts[3]
	case strings.HasSuffix(host, ".visualstudio.com") && len(parts) == 3 && parts[1] == "_git":
		r.Platform, r.Org, r.Project, r.Name = "ado", strings.TrimSuffix(host, ".visualstudio.com"), parts[0], parts[2]
	}
	return r
}
