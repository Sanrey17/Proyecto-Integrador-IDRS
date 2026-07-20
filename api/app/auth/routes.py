"""Rutas de autenticación — SeekGuard API."""

from flask import request
from flask_restful import Resource
from flask_jwt_extended import create_access_token, jwt_required, get_jwt_identity
import bcrypt
from app.data import store

class LoginResource(Resource):
    def post(self):
        data = request.get_json()
        email = data.get("email", "").lower()
        password = data.get("password", "")
        
        user = store.find_user_by_email(email)
        if not user:
            return {"error": "Credenciales inválidas"}, 401
        
        if not bcrypt.checkpw(password.encode(), user["password"].encode()):
            return {"error": "Credenciales inválidas"}, 401
        
        token = create_access_token(identity=user["_id"])
        return {
            "access_token": token,
            "user": {
                "id": user["_id"],
                "email": user["email"],
                "name": user.get("name", ""),
                "role": user.get("role", "admin")
            }
        }, 200

class ProfileResource(Resource):
    @jwt_required()
    def get(self):
        user_id = get_jwt_identity()
        user = store.find_user_by_id(user_id)
        if not user:
            return {"error": "Usuario no encontrado"}, 404
        return {
            "user": {
                "id": user["_id"],
                "email": user["email"],
                "name": user.get("name", ""),
                "role": user.get("role", "admin")
            }
        }, 200
