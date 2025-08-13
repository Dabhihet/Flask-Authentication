from flask import Flask, render_template, redirect, url_for, flash, request, session
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, Length, EqualTo
import secrets
import string
from datetime import datetime, timedelta
import smtplib
from email.mime.text import MIMEText
from config import Config

# Initialize Flask app
app = Flask(__name__)
app.config.from_object(Config)

# Initialize database
db = SQLAlchemy(app)

# Database Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(60), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def _repr_(self):
        return f"User('{self.email}')"

class OTP(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), nullable=False)
    otp_code = db.Column(db.String(6), nullable=False)
    purpose = db.Column(db.String(20), nullable=False)  # 'signup' or 'reset'
    expires_at = db.Column(db.DateTime, nullable=False)
    
    def is_expired(self):
        return datetime.utcnow() > self.expires_at

# Forms
class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

class ForgotPasswordForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    submit = SubmitField('Send OTP')

class VerifyOTPForm(FlaskForm):
    otp = StringField('OTP', validators=[DataRequired(), Length(min=6, max=6)])
    submit = SubmitField('Verify OTP')

class ResetPasswordForm(FlaskForm):
    password = PasswordField('New Password', validators=[DataRequired(), Length(min=8)])
    confirm_password = PasswordField('Confirm Password', 
                                   validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Reset Password')

class SignupForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    submit = SubmitField('Send OTP')

class SignupPasswordForm(FlaskForm):
    password = PasswordField('Password', validators=[DataRequired(), Length(min=8)])
    confirm_password = PasswordField('Confirm Password', 
                                   validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Sign Up')

# Helper Functions
def generate_otp(length=6):
    """Generate a random numeric OTP"""
    return ''.join(secrets.choice(string.digits) for _ in range(length))

def send_email(to_email, subject, body):
    """Send email using SMTP"""
    try:
        msg = MIMEText(body)
        msg['Subject'] = subject
        msg['From'] = app.config['MAIL_DEFAULT_SENDER']
        msg['To'] = to_email
        
        with smtplib.SMTP(app.config['MAIL_SERVER'], app.config['MAIL_PORT']) as server:
            server.starttls()
            server.login(app.config['MAIL_USERNAME'], app.config['MAIL_PASSWORD'])
            server.send_message(msg)
        return True
    except Exception as e:
        print(f"Error sending email: {e}")
        return False

def create_otp_record(email, purpose):
    """Create and store OTP in database"""
    # Delete any existing OTPs for this email and purpose
    OTP.query.filter_by(email=email, purpose=purpose).delete()
    
    otp_code = generate_otp()
    expires_at = datetime.utcnow() + timedelta(seconds=app.config['OTP_EXPIRATION'])
    
    otp_record = OTP(
        email=email,
        otp_code=otp_code,
        purpose=purpose,
        expires_at=expires_at
    )
    db.session.add(otp_record)
    db.session.commit()
    
    return otp_code

# Routes
@app.route('/', methods=['GET', 'POST'])
@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        
        if not user:
            flash('User not found', 'danger')
        elif user.password != form.password.data:  # In real app, use password hashing!
            flash('Incorrect password', 'danger')
        else:
            session['user_email'] = user.email
            flash('Login successful!', 'success')
            return redirect(url_for('home'))
    
    return render_template('login.html', form=form)

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    form = ForgotPasswordForm()
    
    if form.validate_on_submit():
        email = form.email.data
        user = User.query.filter_by(email=email).first()
        
        if not user:
            flash('No account found with this email', 'danger')
            return redirect(url_for('login'))
        
        # Generate and send OTP
        otp_code = create_otp_record(email, 'reset')
        
        # Send email with OTP
        subject = "Password Reset OTP"
        body = f"Your OTP for password reset is: {otp_code}\nThis OTP is valid for 5 minutes."
        
        if send_email(email, subject, body):
            session['reset_email'] = email
            flash('OTP sent to your email', 'success')
            return redirect(url_for('verify_otp', purpose='reset'))
        else:
            flash('Failed to send OTP. Please try again.', 'danger')
    
    return render_template('forgot_password.html', form=form)

@app.route('/verify-otp/<purpose>', methods=['GET', 'POST'])
def verify_otp(purpose):
    if purpose not in ['reset', 'signup']:
        return redirect(url_for('login'))
    
    # Check if email is in session
    email = session.get('reset_email') if purpose == 'reset' else session.get('signup_email')
    if not email:
        return redirect(url_for('login'))
    
    form = VerifyOTPForm()
    
    if form.validate_on_submit():
        otp_record = OTP.query.filter_by(
            email=email,
            otp_code=form.otp.data,
            purpose=purpose
        ).first()
        
        if not otp_record:
            flash('Invalid OTP', 'danger')
        elif otp_record.is_expired():
            flash('OTP has expired', 'danger')
        else:
            session[f'{purpose}_otp_verified'] = True
            flash('OTP verified successfully', 'success')
            
            if purpose == 'reset':
                return redirect(url_for('reset_password'))
            else:
                return redirect(url_for('signup_password'))
    
    return render_template('verify_otp.html', form=form, purpose=purpose)

@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    if not session.get('reset_otp_verified'):
        return redirect(url_for('login'))
    
    form = ResetPasswordForm()
    
    if form.validate_on_submit():
        email = session['reset_email']
        user = User.query.filter_by(email=email).first()
        
        if user:
            user.password = form.password.data  # In real app, hash the password!
            db.session.commit()
            
            # Clean up session
            session.pop('reset_email', None)
            session.pop('reset_otp_verified', None)
            
            # Delete used OTPs
            OTP.query.filter_by(email=email, purpose='reset').delete()
            db.session.commit()
            
            flash('Password updated successfully. Please login.', 'success')
            return redirect(url_for('login'))
    
    return render_template('reset_password.html', form=form)

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    form = SignupForm()
    
    if form.validate_on_submit():
        email = form.email.data
        
        # Check if email already exists
        if User.query.filter_by(email=email).first():
            flash('Email already registered', 'danger')
            return redirect(url_for('login'))
        
        # Generate and send OTP
        otp_code = create_otp_record(email, 'signup')
        
        # Send email with OTP
        subject = "Signup Verification OTP"
        body = f"Your OTP for signup is: {otp_code}\nThis OTP is valid for 5 minutes."
        
        if send_email(email, subject, body):
            session['signup_email'] = email
            flash('OTP sent to your email', 'success')
            return redirect(url_for('verify_otp', purpose='signup'))
        else:
            flash('Failed to send OTP. Please try again.', 'danger')
    
    return render_template('signup.html', form=form)

@app.route('/signup-password', methods=['GET', 'POST'])
def signup_password():
    if not session.get('signup_otp_verified'):
        return redirect(url_for('login'))
    
    form = SignupPasswordForm()
    email = session['signup_email']
    
    if form.validate_on_submit():
        # Create new user
        new_user = User(
            email=email,
            password=form.password.data  # In real app, hash the password!
        )
        db.session.add(new_user)
        db.session.commit()
        
        # Clean up session and OTP
        session.pop('signup_email', None)
        session.pop('signup_otp_verified', None)
        OTP.query.filter_by(email=email, purpose='signup').delete()
        db.session.commit()
        
        flash('Account created successfully. Please login.', 'success')
        return redirect(url_for('login'))
    
    return render_template('signup_password.html', form=form)

@app.route('/home')
def home():
    if 'user_email' not in session:
        return redirect(url_for('login'))
    return render_template('home.html')

@app.route('/logout')
def logout():
    session.pop('user_email', None)
    flash('You have been logged out', 'info')
    return redirect(url_for('login'))

# Create database tables
with app.app_context():
    db.create_all()

if __name__ == '__main__':
    app.run(debug=True)