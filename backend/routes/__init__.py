"""
Route modules for DNSMon API.
Each module contains an APIRouter that is included in the main app.
"""
from .auth import router as auth_router
from .users import router as users_router
from .oidc_providers import router as oidc_providers_router
from .queries import router as queries_router
from .stats import router as stats_router
from .alerts import router as alerts_router
from .settings import router as settings_router
from .sync import router as sync_router
from .domains import router as domains_router
from .blocking import router as blocking_router
from .notifications import router as notifications_router
from .api_keys import router as api_keys_router
from .insights import router as insights_router
from .app_definitions import router as app_definitions_router
from .insight_sources import router as insight_sources_router
from .geoip import router as geoip_router
from .classify import router as classify_router
from .pdns import router as pdns_router
from .ip_exports import router as ip_exports_router

__all__ = [
    'auth_router',
    'users_router',
    'oidc_providers_router',
    'queries_router',
    'stats_router',
    'alerts_router',
    'settings_router',
    'sync_router',
    'domains_router',
    'blocking_router',
    'notifications_router',
    'api_keys_router',
    'insights_router',
    'app_definitions_router',
    'insight_sources_router',
    'geoip_router',
    'classify_router',
    'pdns_router',
    'ip_exports_router',
]
