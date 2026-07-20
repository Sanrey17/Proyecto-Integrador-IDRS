from flask import Flask
from flask_cors import CORS
from flask_jwt_extended import JWTManager
from flask_restful import Api
from flasgger import Swagger
from app.config import Config

SWAGGER_TEMPLATE = {
    "swagger": "2.0",
    "info": {
        "title": "🛡️ SeekGuard API",
        "description": "API del sistema de detección de intrusiones SeekGuard",
        "version": "1.0.0",
    },
    "basePath": "/api",
    "securityDefinitions": {
        "Bearer": {
            "type": "apiKey",
            "name": "Authorization",
            "in": "header",
        }
    },
}

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    
    CORS(app)
    JWTManager(app)
    api = Api(app, prefix="/api")
    Swagger(app, template=SWAGGER_TEMPLATE)
    
    from app.auth.routes import LoginResource, ProfileResource
    from app.alerts.routes import AlertListResource, AlertDetailResource
    from app.traffic.routes import TrafficListResource, TrafficDetailResource
    from app.incidents.routes import IncidentListResource, IncidentDetailResource
    from app.actions.routes import BlockIPResource, BlockedIPListResource
    
    api.add_resource(LoginResource, "/auth/login")
    api.add_resource(ProfileResource, "/auth/profile")
    api.add_resource(AlertListResource, "/alerts")
    api.add_resource(AlertDetailResource, "/alerts/<string:alert_id>")
    api.add_resource(TrafficListResource, "/traffic")
    api.add_resource(TrafficDetailResource, "/traffic/<string:record_id>")
    api.add_resource(IncidentListResource, "/incidents")
    api.add_resource(IncidentDetailResource, "/incidents/<string:incident_id>")
    api.add_resource(BlockIPResource, "/block-ip")
    api.add_resource(BlockedIPListResource, "/block-ip/list")
    
    @app.route("/")
    def index():
        return {
            "system": "SeekGuard API",
            "version": "1.0.0",
            "documentation": "/docs",
            "endpoints": {
                "auth": "/api/auth",
                "alerts": "/api/alerts",
                "traffic": "/api/traffic",
                "incidents": "/api/incidents",
                "block_ip": "/api/block-ip",
            }
        }
    
    return app
