"""Landing zone mode diagram for the segmentation lab (ADR-0007).

Renders docs/architecture-lz.png with official AWS and Kubernetes icons
(mingrammer diagrams) and the official Cilium icon from the CNCF artwork repo
(docs/icons/cilium.png). Run from the repo root: python3 docs/diagram_lz.py
(needs graphviz `dot` on PATH).

Green is the operator path (Cilium images copied into an ECR mirror, the API
reached through an SSM tunnel). Red is the attacker's egress from the
compromised frontend. The internet row targets checkip.amazonaws.com, which
the landing zone firewall allows, so its verdict is pod policy alone. The
lz-firewall row targets example.com, which the firewall drops even in the
baseline, so it is recorded outside the policy matrix as the firewall's proof.
"""
import os

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.compute import EC2, ECR, EKS
from diagrams.aws.management import SystemsManager
from diagrams.aws.network import NATGateway, NetworkFirewall, TransitGateway
from diagrams.custom import Custom
from diagrams.k8s.compute import Pod
from diagrams.onprem.client import User
from diagrams.onprem.network import Internet

ICON = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icons", "cilium.png")

graph_attrs = {"fontsize": "13", "bgcolor": "white", "pad": "0.5", "nodesep": "0.6", "ranksep": "1.1"}
node_attrs = {"fontsize": "11"}
lz_owned = {"style": "dotted", "color": "gray50", "fontcolor": "gray30", "bgcolor": "#f2f2f2"}

operator = {"color": "forestgreen", "fontcolor": "darkgreen", "penwidth": "2"}
attack = {"color": "firebrick", "fontcolor": "firebrick", "style": "dashed"}
egress = {"color": "gray40", "fontcolor": "gray30", "penwidth": "2"}

with Diagram(
    "Segmentation lab in landing zone mode: operator path (green), attacker egress (red)",
    filename="docs/architecture-lz",
    show=False,
    direction="LR",
    graph_attr=graph_attrs,
    node_attr=node_attrs,
):
    laptop = User("operator machine\nhelm, crane, kubectl")
    checkip = Internet("checkip.amazonaws.com\n(allowlisted)")
    example = Internet("example.com\n(not allowlisted)")

    with Cluster("prod account"):
        mirror = ECR("ECR mirror\n4 Cilium images")
        ssm = SystemsManager("Session Manager")
        with Cluster("LZ prod VPC (no NAT, no IGW)"):
            tunnel = EC2("tunnel host")
            with Cluster("EKS, private endpoint, Cilium ENI + Hubble"):
                eks = EKS("control plane")
                cilium = Custom("Cilium policy", ICON)
                frontend = Pod("frontend\n(compromised)")

    with Cluster("network account (landing zone)", graph_attr=lz_owned):
        tgw = TransitGateway("transit gateway")
        firewall = NetworkFirewall("Network Firewall\nallow .amazonaws.com")
        nat = NATGateway("hub NAT")

    laptop >> Edge(label="crane copy", **operator) >> mirror >> Edge(label="pulls", **operator) >> cilium
    laptop >> Edge(**operator) >> ssm >> Edge(**operator) >> tunnel >> Edge(label="443", **operator) >> eks

    frontend >> Edge(label="egress", **attack) >> cilium
    cilium >> Edge(label="baseline only", **egress) >> tgw >> Edge(**egress) >> firewall >> Edge(**egress) >> nat
    nat >> Edge(label="internet row:\ndenied by pod policy after hardening", **attack) >> checkip
    firewall >> Edge(label="lz-firewall row:\ndropped at the firewall", **attack) >> example
