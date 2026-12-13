ARG TERRAFORM_VERSION=latest
FROM hashicorp/terraform:${TERRAFORM_VERSION} AS cli

FROM alpine:3.20
COPY --from=cli /bin/terraform /usr/local/bin/terraform
COPY --from=hashicorp/packer:1.11.2 /bin/packer /usr/local/bin/packer
WORKDIR /workspace
