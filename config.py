import os

class Config:
    # Secret key for session management
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'your-secret-key-here'
    
    # Database configuration
    SQLALCHEMY_DATABASE_URI = 'sqlite:///database.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Email configuration for OTP (using Gmail SMTP)
    MAIL_SERVER = 'smtp.gmail.com'
    MAIL_PORT = 587
    MAIL_USE_TLS = True
    MAIL_USERNAME = 'dabhirraj9230@gmail.com'  # Replace with your Gmail
    MAIL_PASSWORD = 'uamxdenlvfstweop'     # Replac app password (not  main password)
    MAIL_DEFAULT_SENDER = 'your-email@gmail.com'
    
    # OTP configuration
    OTP_EXPIRATION = 300  # 5 minutes in seconds

