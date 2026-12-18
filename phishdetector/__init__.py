"""AI Phishing Detector: flags phishing emails and explains the red flags."""

from .detector import analyze
from .parser import parse_email

__all__ = ["analyze", "parse_email"]
