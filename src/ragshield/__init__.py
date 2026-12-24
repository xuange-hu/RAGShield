"""RAGShield — RAG pipeline security linter."""
__version__ = "0.1.0"

from ragshield.model import Pipeline, PipelineError, load
from ragshield.rules import RULES, check_pipeline
from ragshield.engine import Report, exit_code, scan_file, scan_paths, summary_line

__all__ = [
    "Pipeline", "PipelineError", "load", "RULES", "check_pipeline",
    "Report", "exit_code", "scan_file", "scan_paths", "summary_line",
]
