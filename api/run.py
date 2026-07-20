from app import create_app
from app.data import store
import bcrypt

def seed_demo_data():
    if not store.find_user_by_email("admin@seekguard.local"):
        hashed = bcrypt.hashpw(b"admin123", bcrypt.gensalt()).decode("utf-8")
        store.add_user({
            "email": "admin@seekguard.local",
            "password": hashed,
            "name": "Administrador SeekGuard",
            "role": "superadmin",
        })
        print("  ✔ Usuario admin creado: admin@seekguard.local / admin123")
    
    store.add_alert({
        "title": "Escaneo de puertos detectado",
        "description": "Se detectó un escaneo SYN en los puertos 22, 80, 443, 3306",
        "severity": "high",
        "source": "snort",
        "source_ip": "192.168.1.105",
        "status": "new"
    })
    store.add_alert({
        "title": "Tráfico anómalo en puerto 8080",
        "description": "Patrón de tráfico inusual hacia el puerto 8080",
        "severity": "medium",
        "source": "ai_module",
        "source_ip": "203.0.113.50",
        "status": "new"
    })
    store.add_alert({
        "title": "Intento de fuerza bruta SSH",
        "description": "Más de 100 intentos de login fallidos en SSH",
        "severity": "critical",
        "source": "snort",
        "source_ip": "198.51.100.23",
        "status": "new"
    })
    print("  ✔ 3 alertas de ejemplo creadas")
    
    store.block_ip({
        "ip": "198.51.100.23",
        "reason": "Origen de ataque de fuerza bruta SSH",
        "blocked_by": "auto_response",
    })
    print("  ✔ 1 IP bloqueada de ejemplo")

app = create_app()

if __name__ == "__main__":
    print("\n🛡️  SeekGuard API — Cargando datos de demostración...")
    seed_demo_data()
    print("\n🚀 Servidor iniciando en http://0.0.0.0:5000\n")
    app.run(host="0.0.0.0", port=5000, debug=False)
