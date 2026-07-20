from flask import request
from flask_restful import Resource
from flask_jwt_extended import jwt_required
from app.data import store

class AlertListResource(Resource):
    @jwt_required()
    def get(self):
        severity = request.args.get("severity")
        status = request.args.get("status")
        results = store.get_alerts(severity=severity, status=status)
        return {"total": len(results), "alerts": results}, 200
    
    @jwt_required()
    def post(self):
        data = request.get_json()
        if not data.get("title"):
            return {"error": "El campo 'title' es requerido"}, 400
        alert = store.add_alert(data)
        return {"message": "Alerta creada", "alert": alert}, 201

class AlertDetailResource(Resource):
    @jwt_required()
    def get(self, alert_id):
        alert = store.get_alert_by_id(alert_id)
        if not alert:
            return {"error": "Alerta no encontrada"}, 404
        return {"alert": alert}, 200
    
    @jwt_required()
    def put(self, alert_id):
        data = request.get_json()
        alert = store.update_alert(alert_id, data)
        if not alert:
            return {"error": "Alerta no encontrada"}, 404
        return {"message": "Alerta actualizada", "alert": alert}, 200
    
    @jwt_required()
    def delete(self, alert_id):
        deleted = store.delete_alert(alert_id)
        if not deleted:
            return {"error": "Alerta no encontrada"}, 404
        return {"message": "Alerta eliminada"}, 200
