output "cluster_name" {
  description = "EKS cluster name."
  value       = module.eks.cluster_name
}

output "region" {
  description = "AWS region."
  value       = var.region
}

output "configure_kubectl" {
  description = "Command to point local kubeconfig at this cluster."
  value       = "aws eks update-kubeconfig --region ${var.region} --name ${module.eks.cluster_name} --alias netseg-eks"
}

output "ecr_repository_url" {
  description = "Push the lab image here."
  value       = aws_ecr_repository.lab.repository_url
}

output "network_mode" {
  description = "standalone or lz (ADR-0007)."
  value       = var.network_mode
}

output "cluster_endpoint" {
  description = "API server endpoint. In LZ mode it is private: reach it through make eks-lz-tunnel."
  value       = module.eks.cluster_endpoint
}

output "tunnel_instance_id" {
  description = "SSM tunnel host in LZ mode, empty in standalone mode."
  value       = local.lz ? aws_instance.tunnel[0].id : ""
}

output "mirror_registry" {
  description = "Registry and prefix the Helm post-renderer rewrites the Cilium images to in LZ mode."
  value       = local.lz ? "${data.aws_caller_identity.current.account_id}.dkr.ecr.${var.region}.amazonaws.com/${local.name}/mirror" : ""
}
