variable "name" {
  type = string
}

# This child brings in a second provider that the root never declares.
resource "local_file" "receipt" {
  filename = "release.txt"
  content  = var.name
}
