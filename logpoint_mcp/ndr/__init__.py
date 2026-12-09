"""Logpoint NDR (network detection and response) client."""
from .service import NDRService
from .transport import NDRTransport

__all__ = ["NDRService", "NDRTransport"]
