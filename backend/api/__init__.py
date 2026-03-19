# API routes for spyUSB
from .devices import router as devices_router
from .threats import router as threats_router
from .alerts import router as alerts_router
from .analytics import router as analytics_router
from .settings import router as settings_router
from .lists import router as lists_router
from .activities import router as activities_router
from .simulation import router as simulation_router
from .websocket import router as websocket_router

__all__ = [
    'devices_router',
    'threats_router', 
    'alerts_router',
    'analytics_router',
    'settings_router',
    'lists_router',
    'activities_router',
    'simulation_router',
    'websocket_router'
]
