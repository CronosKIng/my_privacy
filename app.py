from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
from datetime import datetime
import requests
import base64
import os
import uuid
import json

app = Flask(__name__)
app.config['SECRET_KEY'] = 'ismailyussuf33-secret-key-2024-mapinduzi'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///security_system.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Initialize extensions
db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)

# Models
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_admin = db.Column(db.Boolean, default=False)
    
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class SecurityEvidence(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    evidence_id = db.Column(db.String(36), unique=True, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    ip_address = db.Column(db.String(45), nullable=False)
    user_agent = db.Column(db.Text, nullable=True)
    latitude = db.Column(db.Float, nullable=True)
    longitude = db.Column(db.Float, nullable=True)
    accuracy = db.Column(db.String(50), nullable=True)
    exact_address = db.Column(db.Text, nullable=True)
    google_maps_link = db.Column(db.Text, nullable=True)
    photo_filename = db.Column(db.String(255), nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    country = db.Column(db.String(100), nullable=True)
    city = db.Column(db.String(100), nullable=True)
    street = db.Column(db.String(200), nullable=True)
    permissions_granted = db.Column(db.Boolean, default=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

class AdvancedSecurityTracker:
    def __init__(self):
        self.ensure_directories()
    
    def ensure_directories(self):
        """Create directories for storing evidence"""
        os.makedirs('security_photos', exist_ok=True)
        os.makedirs('static/photos', exist_ok=True)
    
    def save_photo_evidence(self, photo_data, evidence_id):
        """Save camera photo as evidence"""
        try:
            if not photo_data or photo_data == 'null':
                return None
                
            if ',' in photo_data:
                photo_data = photo_data.split(',')[1]
            
            image_data = base64.b64decode(photo_data)
            filename = f"{evidence_id}.jpg"
            filepath = os.path.join('security_photos', filename)
            
            with open(filepath, 'wb') as f:
                f.write(image_data)
            
            return filename
        except Exception as e:
            print(f"Error saving photo: {e}")
            return None
    
    def get_detailed_location_info(self, lat, lon):
        """Get exact address and location details"""
        try:
            url = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lon}&zoom=18&addressdetails=1"
            headers = {'User-Agent': 'SecuritySystem/1.0'}
            
            response = requests.get(url, headers=headers)
            data = response.json()
            
            if 'address' in data:
                address = data.get('address', {})
                return {
                    'exact_address': data.get('display_name', 'Unknown'),
                    'country': address.get('country', 'Unknown'),
                    'city': address.get('city') or address.get('town') or address.get('village', 'Unknown'),
                    'street': address.get('road', 'Unknown')
                }
        except Exception as e:
            print(f"Location lookup error: {e}")
        
        return {
            'exact_address': 'Address lookup failed',
            'country': 'Unknown',
            'city': 'Unknown',
            'street': 'Unknown'
        }
    
    def save_security_evidence(self, data, user_id=None):
        """Save all security evidence with permission status"""
        evidence_id = str(uuid.uuid4())
        location = data.get('location', {})
        ip_address = data.get('ip_address')
        permissions = data.get('permissions', 'unknown')
        
        permissions_granted = permissions == 'granted'
        
        location_info = {
            'exact_address': 'Permissions denied' if not permissions_granted else 'Location not available',
            'country': 'Unknown',
            'city': 'Unknown',
            'street': 'Unknown'
        }
        
        if permissions_granted and location.get('latitude'):
            location_info = self.get_detailed_location_info(
                location.get('latitude'), 
                location.get('longitude')
            )
        
        photo_filename = None
        if permissions_granted:
            photo_filename = self.save_photo_evidence(data.get('photo'), evidence_id)
        
        google_maps_link = None
        if location.get('latitude') and location.get('longitude'):
            google_maps_link = f"https://www.google.com/maps?q={location.get('latitude')},{location.get('longitude')}&z=18"
        
        evidence = SecurityEvidence(
            evidence_id=evidence_id,
            user_id=user_id,
            ip_address=ip_address,
            user_agent=data.get('user_agent'),
            latitude=location.get('latitude'),
            longitude=location.get('longitude'),
            accuracy=location.get('accuracy'),
            exact_address=location_info['exact_address'],
            google_maps_link=google_maps_link,
            photo_filename=photo_filename,
            country=location_info['country'],
            city=location_info['city'],
            street=location_info['street'],
            permissions_granted=permissions_granted
        )
        
        db.session.add(evidence)
        db.session.commit()
        
        return {
            'evidence_id': evidence_id,
            'status': 'success',
            'message': f'Security evidence collected - Permissions: {permissions}',
            'google_maps_link': google_maps_link,
            'exact_location': location_info['exact_address'],
            'photo_captured': photo_filename is not None,
            'permissions': permissions
        }

# Initialize security tracker
security_tracker = AdvancedSecurityTracker()

# ==================== USER ROUTES ====================
@app.route('/')
def index():
    """Home page - Stealth service for users"""
    return render_template('index.html')

@app.route('/user/register', methods=['GET', 'POST'])
def user_register():
    """User registration"""
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        
        if not username or not email or not password:
            flash('All fields are required!', 'error')
            return render_template('user_register.html')
        
        if password != confirm_password:
            flash('Passwords do not match!', 'error')
            return render_template('user_register.html')
        
        if User.query.filter_by(username=username).first():
            flash('Username already exists!', 'error')
            return render_template('user_register.html')
        
        if User.query.filter_by(email=email).first():
            flash('Email already registered!', 'error')
            return render_template('user_register.html')
        
        try:
            new_user = User(username=username, email=email, is_admin=False)
            new_user.set_password(password)
            
            db.session.add(new_user)
            db.session.commit()
            
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('user_login'))
            
        except Exception as e:
            db.session.rollback()
            flash('Registration failed! Please try again.', 'error')
    
    return render_template('user_register.html')

@app.route('/user/login', methods=['GET', 'POST'])
def user_login():
    """User login"""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        remember = bool(request.form.get('remember'))
        
        if not username or not password:
            flash('Please enter both username and password!', 'error')
            return render_template('user_login.html')
        
        user = User.query.filter_by(username=username).first()
        
        if user and user.check_password(password) and not user.is_admin:
            login_user(user, remember=remember)
            flash('Login successful!', 'success')
            return redirect(url_for('user_dashboard'))
        else:
            flash('Invalid username or password!', 'error')
    
    return render_template('user_login.html')

@app.route('/user/dashboard')
@login_required
def user_dashboard():
    """User dashboard"""
    if current_user.is_admin:
        return redirect(url_for('admin_dashboard'))
    
    return render_template('user_dashboard.html', user=current_user)

@app.route('/user/logout')
@login_required
def user_logout():
    """User logout"""
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('index'))

# ==================== ADMIN ROUTES ====================
@app.route('/admin')
def admin_login():
    """Admin login page"""
    return render_template('admin_login.html')

@app.route('/admin/auth', methods=['POST'])
def admin_auth():
    """Admin authentication"""
    email = request.form.get('email')
    password = request.form.get('password')
    
    if not email or not password:
        flash('Please enter both email and password!', 'error')
        return redirect(url_for('admin_login'))
    
    user = User.query.filter_by(email=email).first()
    
    if user and user.check_password(password) and user.is_admin:
        login_user(user)
        flash('Admin login successful!', 'success')
        return redirect(url_for('admin_dashboard'))
    else:
        flash('Invalid admin credentials!', 'error')
        return redirect(url_for('admin_login'))

@app.route('/admin/dashboard')
@login_required
def admin_dashboard():
    """Admin dashboard"""
    if not current_user.is_admin:
        flash('Access denied! Admin privileges required.', 'error')
        return redirect(url_for('index'))
    
    # Get stats for admin dashboard
    total_users = User.query.filter_by(is_admin=False).count()
    total_evidence = SecurityEvidence.query.count()
    recent_evidence = SecurityEvidence.query.order_by(SecurityEvidence.timestamp.desc()).limit(10).all()
    
    return render_template('admin_dashboard.html', 
                         user=current_user,
                         total_users=total_users,
                         total_evidence=total_evidence,
                         recent_evidence=recent_evidence)

@app.route('/admin/evidence')
@login_required
def admin_evidence():
    """Admin evidence view"""
    if not current_user.is_admin:
        flash('Access denied! Admin privileges required.', 'error')
        return redirect(url_for('index'))
    
    evidence_records = SecurityEvidence.query.order_by(SecurityEvidence.timestamp.desc()).all()
    return render_template('admin_evidence.html', evidence_records=evidence_records, user=current_user)

@app.route('/admin/users')
@login_required
def admin_users():
    """Admin users management"""
    if not current_user.is_admin:
        flash('Access denied! Admin privileges required.', 'error')
        return redirect(url_for('index'))
    
    users = User.query.filter_by(is_admin=False).order_by(User.created_at.desc()).all()
    return render_template('admin_users.html', users=users, user=current_user)

@app.route('/admin/logout')
@login_required
def admin_logout():
    """Admin logout"""
    logout_user()
    flash('Admin logged out successfully.', 'info')
    return redirect(url_for('admin_login'))

# ==================== SHARED ROUTES ====================
@app.route('/save-security-data', methods=['POST'])
def save_security_data():
    """Endpoint to save security evidence"""
    try:
        security_data = request.json
        user_id = current_user.id if current_user.is_authenticated else None
        result = security_tracker.save_security_evidence(security_data, user_id)
        return jsonify(result)
        
    except Exception as e:
        print(f"Error saving security data: {e}")
        return jsonify({'status': 'error', 'message': str(e)})

@app.route('/security_photos/<filename>')
def serve_photo(filename):
    """Serve security photos"""
    try:
        return send_file(os.path.join('security_photos', filename))
    except Exception as e:
        return "Photo not found", 404

# Initialize database
def initialize_database():
    """Initialize database with admin user"""
    try:
        print("🔄 Creating database...")
        
        db.create_all()
        print("✅ Database tables created successfully!")
        
        # Create admin user if not exists
        admin_email = 'ismailyussuf33@gmail.com'
        admin_user = User.query.filter_by(email=admin_email).first()
        
        if not admin_user:
            admin_user = User(
                username='admin', 
                email=admin_email, 
                is_admin=True
            )
            admin_user.set_password('Mapinduzi@33')
            db.session.add(admin_user)
            db.session.commit()
            print("✅ Admin user created successfully!")
        else:
            # Update existing admin user
            admin_user.is_admin = True
            admin_user.set_password('Mapinduzi@33')
            db.session.commit()
            print("✅ Admin user updated successfully!")
        
        print("🔐 Admin Credentials:")
        print("   📧 Email: ismailyussuf33@gmail.com")
        print("   🔑 Password: Mapinduzi@33")
        
    except Exception as e:
        print(f"❌ Database initialization error: {e}")

# Initialize when app starts
with app.app_context():
    initialize_database()

if __name__ == '__main__':
    print("🚀 Starting Security System...")
    print("🌐 User Area: http://localhost:5000/")
    print("👑 Admin Area: http://localhost:5000/admin")
    print("📧 Admin Login: ismailyussuf33@gmail.com / Mapinduzi@33")
    app.run(debug=True, host='0.0.0.0', port=5000)
