terraform {
  backend "local" {}
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

module "labels" {
  source  = "acme/labels/aws"
  version = ">= 1.0"
}
