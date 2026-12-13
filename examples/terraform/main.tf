terraform {
  required_version = ">= 1.6"

  backend "local" {}

  required_providers {
    random = {
      source  = "hashicorp/random"
      version = ">= 3.6"
    }
  }
}

resource "random_id" "suffix" {
  byte_length = 4
}

module "receipt" {
  source = "./modules/receipt"
  name   = random_id.suffix.hex
}
