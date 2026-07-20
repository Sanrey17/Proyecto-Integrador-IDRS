from flask import request
from flask_restful import Resource
from flask_jwt_extended import jwt_required
from app.data import store

class IncidentListResource(Resource):
    @jwt_required()
    def get(self):
        status = request.args.get("status")
        priority = request.args.get("priority")
        results = store.get_incidents(status=status, priority=priority)
        return {"total": len(results), "incidents": results}, 200
    
    @jwt_required()
    def post(self):
        data = request.get_json()
        if not data.get("title"):
            return {"error": "El campo 'title' es requerido"}, 400
        incident = store.add_incident(data)
        return {"message": "Incidente creado", "incident": incident}, 201

class IncidentDetailResource(Resource):
    @jwt_required()
    def get(self, incident_id):
        incident = store.get_incident_by_id(incident_id)
        if not incident:
            return {"error": "Incidente no encontrado"}, 404
        return {"incident": incident}, 200
    
    @jwt_required()
    def put(self, incident_id):
        data = request.get_json()
        incident = store.update_incident(incident_id, data)
        if not incident:
            return {"error": "Incidente no encontrado"}, 404
        return {"message": "Incidente actualizado", "incident": incident}, 200
    
    @jwt_required()
    def delete(self, incident_id):
        deleted = store.delete_incident(incident_id)
        if not deleted:
            return {"error": "Incidente no encontrado"}, 404
        return {"message": "Incidente eliminado"}, 200
