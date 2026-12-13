terraform {
  required_version = "= 1.9.8"
  cloud {
    organization = "example-team"
    workspaces {
      name = "labels"
    }
  }
}
