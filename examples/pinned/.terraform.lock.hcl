# Synthetic selection for the scanner. Real locks also need reviewed hashes.
provider "registry.terraform.io/hashicorp/random" {
  version     = "3.6.3"
  constraints = "3.6.3"
}
