terraform {
  required_version = "= 1.9.8"
  cloud {
    hostname     = "terraform.example.org"
    organization = "example-team"
    workspaces {
      name = "internal"
    }
  }
}
