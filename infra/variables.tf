variable "region" {
  description = "AWS region."
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment, tagged onto every resource for cost allocation."
  type        = string
  default     = "lab"
}

variable "cluster_name" {
  description = "EKS cluster name."
  type        = string
  default     = "netseg"
}

variable "cost_center" {
  description = "Chargeback code, house format cc-NNNN, stamped on every resource via default_tags so the shared FinOps gate can allocate the spend."
  type        = string
  default     = "cc-1009"

  validation {
    condition     = can(regex("^cc-[0-9]{4}$", var.cost_center))
    error_message = "cost_center must match the house format cc-NNNN (e.g. cc-1009)."
  }
}

variable "cluster_public_access_cidrs" {
  description = <<-EOT
    CIDRs allowed to reach the public EKS API endpoint. The scenario runner
    drives the cluster from the operator's machine, so the endpoint is public but
    scoped to a single /32. The default is a non-routable placeholder so a bare
    apply fails loudly; `make eks-plan` passes your own IPv4 /32.
  EOT
  type        = list(string)
  default     = ["192.0.2.1/32"] # TEST-NET-1, non-routable: forces an explicit value

  validation {
    condition     = !contains(var.cluster_public_access_cidrs, "0.0.0.0/0")
    error_message = "Refusing 0.0.0.0/0. Scope the endpoint to your own /32."
  }
}

variable "cluster_version" {
  description = "EKS Kubernetes version. Standard-support version that Cilium 1.20 supports."
  type        = string
  default     = "1.36"
}

variable "node_instance_type" {
  description = "Instance type for each of the two single-node groups."
  type        = string
  default     = "t3.medium"
}

variable "vpc_cidr" {
  description = "CIDR block for the lab VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "network_mode" {
  description = <<-EOT
    standalone builds the lab's own VPC (NAT, public API endpoint scoped to one
    /32). lz lands the cluster in the AWS landing zone's prod VPC: no NAT,
    egress through the TGW and Network Firewall, private API endpoint reached
    through an SSM tunnel, Cilium images from the ECR mirror (ADR-0007).
  EOT
  type        = string
  default     = "standalone"

  validation {
    condition     = contains(["standalone", "lz"], var.network_mode)
    error_message = "network_mode must be standalone or lz."
  }
}

variable "lz_vpc_name" {
  description = "Name tag of the landing zone's prod VPC (aws-landing-zone workload/vpc.tf)."
  type        = string
  default     = "prod-workload"
}

variable "tunnel_instance_type" {
  description = "Instance type of the SSM tunnel host in LZ mode (x86, the LZ allows AL2023 x86_64 images only)."
  type        = string
  default     = "t3.nano"
}
