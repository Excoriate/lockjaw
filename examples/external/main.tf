module "labels" {
  source = "git::https://github.com/example/terraform-labels.git?ref=main"
}

module "network" {
  source  = "example/network/aws"
  version = "~> 2.0"
}
