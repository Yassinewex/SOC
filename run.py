"""Lance SOC. Variables : HOST (127.0.0.1), PORT (5000), DEBUG (1 = rechargement automatique, poste local seulement)."""
import os
from app import create_app

app = create_app()

if __name__ == "__main__":
    hote, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "5000"))
    if os.environ.get("DEBUG") == "1":
        # Le débogueur Flask exécute du code : il n'est jamais exposé hors de la machine.
        app.run(debug=True, host="127.0.0.1", port=port)
    else:
        from waitress import serve
        print(f"SOC : http://{'localhost' if hote in ('127.0.0.1', '0.0.0.0') else hote}:{port}  (Ctrl+C pour arrêter)")
        serve(app, host=hote, port=port, threads=8)
