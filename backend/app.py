# backend/app.py
"""FastAPI application entry point"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import logging
import sys
import os

# Add parent directory to path to support running from backend directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import get_settings
from database import init_db, close_db, create_test_user
from api import auth_routes

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage app startup and shutdown"""
    # Startup
    logger.info("Starting app...")
    yield
    # Shutdown
    logger.info("Shutting down...")


def create_app() -> FastAPI:
    """Create and configure FastAPI application"""
    try:
        settings = get_settings()

        # Initialize database at app creation time
        if not init_db(settings.MONGODB_URI, settings.DATABASE_NAME):
            logger.error("[ERROR] Failed to initialize database")

        app = FastAPI(
            title=settings.APP_NAME,
            version=settings.APP_VERSION,
            debug=settings.DEBUG,
            # lifespan=lifespan,
        )

        # Add CORS middleware
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.CORS_ORIGINS,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

        # Include routers
        app.include_router(auth_routes.router)
        
        # Import and include device routes
        from api import device_routes
        app.include_router(device_routes.router)
        
        # Import and include zerotrust routes
        from api import zerotrust_routes
        app.include_router(zerotrust_routes.router)
        
        # Import and include admin routes
        from api import admin_routes
        app.include_router(admin_routes.router)

        # Health check endpoint
        @app.get("/health")
        async def health_check():
            try:
                logger.info("Health check requested")
                result = {
                    "status": "healthy",
                    "app": settings.APP_NAME,
                    "version": settings.APP_VERSION,
                }
                logger.info(f"Health check response: {result}")
                return result
            except Exception as e:
                logger.error(f"Health check error: {e}", exc_info=True)
                raise

        # Root endpoint
        @app.get("/")
        async def root():
            return {
                "service": "Zero Trust Platform",
                "version": settings.APP_VERSION,
                "endpoints": {
                    "health": "/health",
                    "auth": "/api/auth",
                },
            }

        return app
    except Exception as e:
        logger.error(f"Error creating app: {e}", exc_info=True)
        raise

        return app
    except Exception as e:
        logger.error(f"Error creating app: {e}", exc_info=True)
        raise


app = create_app()

if __name__ == "__main__":
    import uvicorn

    settings = get_settings()

    uvicorn.run(
        "app:app",
        host=settings.SERVER_HOST,
        port=settings.SERVER_PORT,
        reload=settings.DEBUG,
    )

