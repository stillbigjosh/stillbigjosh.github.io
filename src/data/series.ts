export interface SeriesDef {
  id: string;
  title: string;
  kicker: string;
  desc: string;
  tags: string;
  parts: string[];
}

/**
 * Reading order for writeup series. Writeups that are not listed here still get
 * a page at /writeup/<slug>/ and appear in the "More writeups" sidebar group.
 */
export const series: SeriesDef[] = [
  {
    id: "kubernetes",
    title: "Kubernetes Security",
    kicker: "Kubernetes . RBAC Attack Paths . Privilege Escalation",
    desc: "Offensive Kubernetes security: mapping RBAC attack paths, breaking out of pods to nodes, stealing credentials from the kubelet filesystem, and pivoting across identities to cluster compromise.",
    tags: "Kubernetes . kube-reaper . RBAC . Pentesting",
    parts: ["kube-reaper-breakout", "kube-reaper-owasp"],
  },
  {
    id: "adaptix",
    title: "Hardening Adaptix C2",
    kicker: "Red Team . C2 Infrastructure . OPSEC",
    desc: "A multi-part series on hardening an Adaptix C2 deployment for red team operations. Covers initial setup, reducing infrastructure and agent fingerprints, cloud dead-drop channels, and beacon source modifications.",
    tags: "Adaptix C2 . Red Team . OPSEC",
    parts: [
      "adaptix-setup",
      "adaptix-hardening",
      "adaptix-graph-c2",
      "adaptix-beacon-mods",
      "adaptix-cipher-mods",
    ],
  },
  {
    id: "evasion-engineering",
    title: "Evasion Engineering",
    kicker: "Evasion Engineering . Custom . Malware Development",
    desc: "Evasive techniques and operational security lessons learned from experimenting and the field. Each post covers a specific problem, failed approaches, and solutions that worked.",
    tags: "Evasion Engineering . C2 Development . AV Bypass",
    parts: ["loader-evasion", "bof-vs-vm", "hazybeacon-emulation"],
  },
  {
    id: "ad",
    title: "Active Directory",
    kicker: "Purple Team . Active Directory . Elastic",
    desc: "Building and attacking Active Directory environments with full defensive visibility. From deploying a multi-domain cyber range with Elastic stack monitoring to structured detection scenarios that map attacks to Elastic rules and KQL queries.",
    tags: "Active Directory . Elastic . Purple Team",
    parts: ["goad-writeup", "detection-scenarios", "red-team-workflow"],
  },
];

export function getSeries(id: string): SeriesDef | undefined {
  return series.find((entry) => entry.id === id);
}
