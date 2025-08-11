from flask import Flask
from flask_sqlalchemy import SQLAlchemy
import os

db = SQLAlchemy()

def create_app():
    # Manually set base and template path
    base_dir = os.path.abspath(os.path.dirname(__file__))
    templates_dir = os.path.join(base_dir, '..', 'templates')
    static_dir = os.path.join(base_dir, '..', 'static')

    app = Flask(__name__, template_folder=templates_dir, static_folder=static_dir)

    app.config['SECRET_KEY'] = 'your_secret_key'
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///../database/db.sqlite3'
    app.config['UPLOAD_FOLDER'] = os.path.join(base_dir, '..', 'dataset', 'samples')

    db.init_app(app)

    from app.routes import main
    app.register_blueprint(main)

    return app
