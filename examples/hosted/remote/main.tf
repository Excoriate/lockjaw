terraform {
  required_version = "= 1.9.8"
  backend "remote" {
    hostname     = "app.terraform.io"
    organization = "example-team"
    workspaces {
      name = "network"
    }
  }
}
