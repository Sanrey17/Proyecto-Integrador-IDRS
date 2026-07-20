from flask import request
from flask_restful import Resource
from flask_jwt_extended import jwt_required
from app.data import store

class TrafficListResource(Resource):
    @jwt_required()
    def get(self):
        protocol = request.args.get("protocol")
        results = store.get_traffic(protocol=protocol)
        return {"total": len(results), "records": results}, 200
    
    @jwt_required()
    def post(self):
        data = request.get_json()
        if not data.get("source_ip") or not data.get("destination_ip"):
            return {"error": "source_ip y destination_ip son requeridos"}, 400
        record = store.add_traffic(data)
        return {"message": "Tráfico registrado", "record": record}, 201

class TrafficDetailResource(Resource):
    @jwt_required()
    def get(self, record_id):
        record = store.get_traffic_by_id(record_id)
        if not record:
            return {"error": "Registro no encontrado"}, 404
        return {"record": record}, 200
    
    @jwt_required()
    def delete(self, record_id):
        deleted = store.delete_traffic(record_id)
        if not deleted:
            return {"error": "Registro no encontrado"}, 404
        return {"message": "Registro eliminado"}, 200
