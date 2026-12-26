"""SkillSentinel — a static, evidence-first audit for Agent Skills."""
__version__ = "0.1.0"

from .scanner import Finding, ScanReport, scan, to_markdown

__all__ = ["Finding", "ScanReport", "scan", "to_markdown"]

