from flask import request
from flask_restful import Resource
from flask_jwt_extended import jwt_required
from app.data import store

class BlockIPResource(Resource):
    @jwt_required()
    def post(self):
        data = request.get_json()
        ip = data.get("ip")
        if not ip:
            return {"error": "IP requerida"}, 400
        if store.is_ip_blocked(ip):
            return {"error": f"IP {ip} ya está bloqueada"}, 409
        entry = store.block_ip(data)
        return {"message": f"IP {ip} bloqueada", "blocked_ip": entry}, 201

class BlockedIPListResource(Resource):
    @jwt_required()
    def get(self):
        ips = store.get_blocked_ips()
        return {"total": len(ips), "blocked_ips": ips}, 200
