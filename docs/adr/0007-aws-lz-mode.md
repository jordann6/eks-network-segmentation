# ADR-0007: Run the EKS lab on the AWS landing zone (LZ mode)

- **Status:** accepted
- **Date:** 2026-12-05

## Context

The lab already deploys into the landing zone's `prod` member account, but it
builds its own VPC with a NAT gateway and exposes a public API endpoint scoped
to one /32. The self-healing platform lab gained an LZ mode the same day
(k8s-self-healing-platform ADR-0029). This port follows the same decisions, so
the segmentation result can also be shown on a governed network.

ADR-0002 is the constraint. Only policy may differ between the baseline and the
hardened run, and it explicitly keeps any firewall out, because a firewall
would also deny the egress rows. The LZ puts every prod workload behind AWS
Network Firewall with a domain allowlist that passes `.amazonaws.com` and
nothing else. Run unchanged, the internet-egress row would read Denied in the
baseline too, and the hardened Denied could no longer be credited to policy.

## Decision

`EKS_NETWORK=lz` (Terraform `network_mode`) is a second way to run the EKS
target. Standalone stays the default and is unchanged.

1. **Network.** The cluster goes in the LZ prod VPC's node subnets, found by the
   tags the LZ writes (`Name=prod-workload`, `Tier=node`). The lab's VPC and
   NAT are not created. The lab never tags or changes an LZ-owned resource.
2. **The internet row keeps its meaning.** In LZ mode it targets
   `checkip.amazonaws.com`. That host is public, the firewall allows it, and the
   prod VPC has no endpoint for it, so the request really leaves through the
   TGW, the firewall and the hub NAT. Baseline Allowed against hardened Denied is
   still down to pod policy alone.
3. **The firewall gets its own row, outside the matrix.** `lz-firewall` sends the
   foothold to `example.com:443` and expects Denied in every profile. The
   baseline column is the firewall proof: Hubble records the flow FORWARDED
   (pod policy let it out) and no response comes back. With no FORWARDED flow,
   the baseline result is `error`, never a credited firewall. This is the
   "separate profile later" ADR-0002 anticipated.
4. **Images.** The firewall blocks quay.io, so `make eks-lz-mirror` copies the
   four pinned Cilium images into ECR with `crane` from the operator machine,
   and keeps their digests. A Helm post-renderer (`cilium/lz-mirror`, the same
   one the self-healing lab uses) points the chart at the mirror. The lab image
   is already in ECR.
5. **Access.** The API endpoint is private only. `make eks-lz-tunnel` runs a
   Session Manager port forward through a small AL2023 instance in the node
   subnet, and the `netseg-eks` context uses `tls-server-name` so the API
   server certificate still verifies. kubectl, the Hubble relay port-forward and
   the runner all go through it.

Everything ADR-0002 holds fixed is still the same in both runs. That covers the
node security group (self-trusting, all ports), IMDSv2 with hop limit 2, the
foothold's empty RBAC and the DNS config. The LZ declarative policy sets
account defaults for metadata, but an explicit launch template setting wins,
and the metadata row's baseline must still read Allowed. The first session
checks that.

## Cost

Infracost, list prices. The lab alone is about $0.24 an hour standalone. The LZ
network and workload roots (with `enable_eks=false` and `enable_rds=false`) add
about $0.91 an hour, which is shared with any other lab proven in the same
session.

## Alternatives rejected

| Option | Why not |
| ------ | ------- |
| Run the internet row unchanged in LZ mode | Denied in both runs, so the hardened result proves nothing about policy (ADR-0002). |
| Drop the internet row in LZ mode | Loses a row the standalone matrix has, for no reason once an allowlisted target exists. |
| Allow example.com in the LZ firewall for the session | Weakens the LZ's main egress claim, and the LZ drift check would flag it. |
| ECR pull-through cache for quay.io | Works without credentials for Quay, but the AWS docs disagree on how the first pull is routed from a VPC with no internet. Copying from the laptop has no such question. |
