"""KeryxOSINT / KeryxOSINT 22 Modular OSINT Collectors Package.

Includes Batch A (#1-#11: Identity, Dev, Email) and Batch B (#12-#22: Domain, Media, Archives, Forensics).
"""

from . import (
    academic_research,
    activity_heatmap,
    avatar_clustering,
    cert_transparency,
    company_registry,
    dns_mail_fingerprint,
    document_metadata,
    email_mx_checker,
    entity_graph,
    git_commit_forensics,
    gravatar_resolver,
    image_exif,
    linktree_parser,
    package_registries,
    paste_code_monitor,
    pgp_keyserver,
    phone_carrier_metadata,
    search_dork_matrix,
    stackexchange_profiler,
    username_permutator,
    wayback_history,
    whois_rdap
)

COLLECTOR_REGISTRY = {
    "git_commit_forensics": git_commit_forensics.run,
    "pgp_keyserver": pgp_keyserver.run,
    "gravatar_resolver": gravatar_resolver.run,
    "cert_transparency": cert_transparency.run,
    "wayback_history": wayback_history.run,
    "dns_mail_fingerprint": dns_mail_fingerprint.run,
    "whois_rdap": whois_rdap.run,
    "avatar_clustering": avatar_clustering.run,
    "package_registries": package_registries.run,
    "stackexchange_profiler": stackexchange_profiler.run,
    "search_dork_matrix": search_dork_matrix.run,
    "document_metadata": document_metadata.run,
    "image_exif": image_exif.run,
    "username_permutator": username_permutator.run,
    "linktree_parser": linktree_parser.run,
    "email_mx_checker": email_mx_checker.run,
    "phone_carrier_metadata": phone_carrier_metadata.run,
    "academic_research": academic_research.run,
    "company_registry": company_registry.run,
    "paste_code_monitor": paste_code_monitor.run,
    "activity_heatmap": activity_heatmap.run,
    "entity_graph": entity_graph.run
}

__all__ = [
    "academic_research",
    "activity_heatmap",
    "avatar_clustering",
    "cert_transparency",
    "company_registry",
    "dns_mail_fingerprint",
    "document_metadata",
    "email_mx_checker",
    "entity_graph",
    "git_commit_forensics",
    "gravatar_resolver",
    "image_exif",
    "linktree_parser",
    "package_registries",
    "paste_code_monitor",
    "pgp_keyserver",
    "phone_carrier_metadata",
    "search_dork_matrix",
    "stackexchange_profiler",
    "username_permutator",
    "wayback_history",
    "whois_rdap",
    "COLLECTOR_REGISTRY"
]
