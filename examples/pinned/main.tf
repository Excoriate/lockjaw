terraform {
  required_version = "= 1.9.8"

  backend "local" {}

  required_providers {
    random = {
      source  = "hashicorp/random"
      version = "= 3.6.3"
    }
  }
}

resource "random_id" "suffix" {
  byte_length = 4
}
