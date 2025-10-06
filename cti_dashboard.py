#!/usr/bin/env python3
"""
Cyber Threat Intelligence Dashboard

Features:
- Aggregates threat feeds from multiple sources
- Real-time threat data visualization
- IOC lookup for IPs/domains
- Threat metrics and trends
- Tagging and export functionality
"""

import os
import json
import re
import time
import random
import hashlib
import threading
from datetime import datetime, timedelta
from collections import defaultdict
import requests
from flask import Flask, render_template, request, jsonify, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
import plotly.graph_objs as go
import pandas as pd
import numpy as np

# Initialize Flask app
app = Flask(__name__)
app.config['SECRET_KEY'] = 'cyber-threat-intelligence-dashboard-secret-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///cti_dashboard.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Initialize database
db = SQLAlchemy(app)

# Database models
class ThreatFeed(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    source = db.Column(db.String(100), nullable=False)
    last_updated = db.Column(db.DateTime, default=datetime.utcnow)
    threat_count = db.Column(db.Integer, default=0)

class Indicator(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    indicator_type = db.Column(db.String(20), nullable=False)  # IP, Domain, Hash
    value = db.Column(db.String(255), nullable=False)
    threat_level = db.Column(db.String(20), nullable=False)  # Low, Medium, High, Critical
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    tags = db.Column(db.Text)  # JSON list of tags
    source_feed = db.Column(db.String(100))
    description = db.Column(db.Text)

class LookupHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    query = db.Column(db.String(255), nullable=False)
    query_type = db.Column(db.String(20), nullable=False)
    result = db.Column(db.Text)  # JSON result
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

# Create tables
with app.app_context():
    db.create_all()

# Mock threat data for demonstration
MOCK_THREAT_FEEDS = [
    {"name": "AlienVault OTX", "source": "AlienVault", "threat_count": 12450},
    {"name": "VirusTotal", "source": "VirusTotal", "threat_count": 8760},
    {"name": "AbuseIPDB", "source": "AbuseIPDB", "threat_count": 15320},
    {"name": "Emerging Threats", "source": "Proofpoint", "threat_count": 9800},
    {"name": "PhishTank", "source": "PhishTank", "threat_count": 3420}
]

MOCK_INDICATORS = [
    {"type": "IP", "value": "192.168.1.100", "threat_level": "High", "tags": ["malware", "botnet"], "source": "AbuseIPDB"},
    {"type": "Domain", "value": "malicious-site.com", "threat_level": "Critical", "tags": ["phishing", "c2"], "source": "PhishTank"},
    {"type": "Hash", "value": "e99a18c428cb38d5f260853678922e03", "threat_level": "High", "tags": ["ransomware"], "source": "VirusTotal"},
    {"type": "IP", "value": "203.0.113.45", "threat_level": "Medium", "tags": ["scanner"], "source": "Emerging Threats"},
    {"type": "Domain", "value": "suspicious-domain.net", "threat_level": "Medium", "tags": ["malware"], "source": "AlienVault OTX"}
]

# Global variables for dashboard data
threat_feeds = []
indicators = []
lookup_history = []

def init_mock_data():
    """Initialize mock data for demonstration"""
    global threat_feeds, indicators, lookup_history
    
    # Clear existing data
    threat_feeds.clear()
    indicators.clear()
    lookup_history.clear()
    
    # Populate mock data
    for feed_data in MOCK_THREAT_FEEDS:
        feed = ThreatFeed(
            name=feed_data["name"],
            source=feed_data["source"],
            threat_count=feed_data["threat_count"]
        )
        threat_feeds.append(feed)
    
    for ind_data in MOCK_INDICATORS:
        indicator = Indicator(
            indicator_type=ind_data["type"],
            value=ind_data["value"],
            threat_level=ind_data["threat_level"],
            tags=json.dumps(ind_data["tags"]),
            source_feed=ind_data["source"]
        )
        indicators.append(indicator)

def simulate_threat_data():
    """Simulate real-time threat data updates"""
    while True:
        # Simulate new threats
        if random.random() > 0.7:  # 30% chance of new threat
            threat_types = ["IP", "Domain", "Hash"]
            threat_levels = ["Low", "Medium", "High", "Critical"]
            
            new_indicator = Indicator(
                indicator_type=random.choice(threat_types),
                value=f"{'.'.join([str(random.randint(0, 255)) for _ in range(4)])}" if random.choice(threat_types) == "IP" 
                      else f"{''.join(random.choices('abcdefghijklmnopqrstuvwxyz', k=10))}.com",
                threat_level=random.choice(threat_levels),
                tags=json.dumps(random.sample(["malware", "phishing", "botnet", "ransomware", "c2", "scanner"], 
                                             random.randint(1, 3))),
                source_feed=random.choice([f["name"] for f in MOCK_THREAT_FEEDS])
            )
            indicators.append(new_indicator)
            
            # Update threat count in feeds
            for feed in threat_feeds:
                if feed.name == new_indicator.source_feed:
                    feed.threat_count += 1
                    feed.last_updated = datetime.utcnow()
        
        time.sleep(5)  # Update every 5 seconds

# Start threat simulation in background thread
threat_thread = threading.Thread(target=simulate_threat_data, daemon=True)
threat_thread.start()

# Initialize mock data
init_mock_data()

@app.route('/')
def index():
    """Main dashboard page"""
    # Get recent indicators
    recent_indicators = sorted(indicators, key=lambda x: x.last_seen, reverse=True)[:10]
    
    # Threat level distribution
    threat_levels = defaultdict(int)
    for indicator in indicators:
        threat_levels[indicator.threat_level] += 1
    
    # Indicator type distribution
    indicator_types = defaultdict(int)
    for indicator in indicators:
        indicator_types[indicator.indicator_type] += 1
    
    # Recent lookup history
    recent_lookups = sorted(lookup_history, key=lambda x: x.timestamp, reverse=True)[:5]
    
    return render_template('dashboard.html', 
                          threat_feeds=threat_feeds,
                          recent_indicators=recent_indicators,
                          threat_levels=threat_levels,
                          indicator_types=indicator_types,
                          recent_lookups=recent_lookups)

@app.route('/indicators')
def indicators_page():
    """Indicators page"""
    # Filter and sort indicators
    indicator_type = request.args.get('type', 'all')
    threat_level = request.args.get('level', 'all')
    search_query = request.args.get('search', '').lower()
    
    filtered_indicators = indicators
    
    if indicator_type != 'all':
        filtered_indicators = [i for i in filtered_indicators if i.indicator_type == indicator_type]
    
    if threat_level != 'all':
        filtered_indicators = [i for i in filtered_indicators if i.threat_level == threat_level]
    
    if search_query:
        filtered_indicators = [i for i in filtered_indicators 
                              if search_query in i.value.lower() or 
                                 search_query in i.source_feed.lower() or
                                 any(search_query in tag.lower() for tag in json.loads(i.tags))]
    
    # Sort by threat level (Critical > High > Medium > Low)
    level_order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    filtered_indicators.sort(key=lambda x: level_order.get(x.threat_level, 0), reverse=True)
    
    return render_template('indicators.html', 
                          indicators=filtered_indicators,
                          indicator_type=indicator_type,
                          threat_level=threat_level,
                          search_query=search_query)

@app.route('/lookup', methods=['GET', 'POST'])
def lookup():
    """IOC lookup page"""
    if request.method == 'POST':
        query = request.form.get('query', '').strip()
        query_type = request.form.get('query_type', 'auto')
        
        if not query:
            return render_template('lookup.html', error="Please enter an IP, domain, or hash to lookup")
        
        # Determine query type if auto
        if query_type == 'auto':
            if '.' in query and all(c.isdigit() or c == '.' for c in query):
                query_type = 'IP'
            elif re.match(r'^[a-fA-F0-9]{32}$', query):
                query_type = 'Hash'
            else:
                query_type = 'Domain'
        
        # Simulate API lookup (in real implementation, call actual APIs)
        result = simulate_api_lookup(query, query_type)
        
        # Save to lookup history
        lookup_entry = LookupHistory(
            query=query,
            query_type=query_type,
            result=json.dumps(result)
        )
        lookup_history.append(lookup_entry)
        
        return render_template('lookup.html', 
                              query=query, 
                              query_type=query_type, 
                              result=result)
    
    return render_template('lookup.html')

def simulate_api_lookup(query, query_type):
    """Simulate API lookup for demonstration"""
    # In a real implementation, this would call actual threat intelligence APIs
    threat_levels = ["Low", "Medium", "High", "Critical"]
    
    if query_type == "IP":
        return {
            "query": query,
            "type": "IP Address",
            "threat_level": random.choice(threat_levels),
            "abuse_score": random.randint(0, 100),
            "reports": random.randint(0, 50),
            "last_reported": (datetime.utcnow() - timedelta(days=random.randint(0, 30))).strftime("%Y-%m-%d"),
            "geolocation": {
                "country": random.choice(["United States", "China", "Russia", "Germany", "Brazil"]),
                "city": random.choice(["New York", "Beijing", "Moscow", "Berlin", "Sao Paulo"])
            },
            "tags": random.sample(["malware", "botnet", "scanner", "bruteforce", "ssh_abuser"], 
                                 random.randint(1, 3))
        }
    elif query_type == "Domain":
        return {
            "query": query,
            "type": "Domain",
            "threat_level": random.choice(threat_levels),
            "category": random.choice(["phishing", "malware", "parking", "legitimate"]),
            "creation_date": (datetime.utcnow() - timedelta(days=random.randint(30, 1000))).strftime("%Y-%m-%d"),
            "expiration_date": (datetime.utcnow() + timedelta(days=random.randint(30, 365))).strftime("%Y-%m-%d"),
            "nameservers": [f"ns{random.randint(1, 4)}.example.com" for _ in range(random.randint(2, 4))],
            "tags": random.sample(["phishing", "c2", "malware_distribution", "suspicious"], 
                                 random.randint(1, 3))
        }
    elif query_type == "Hash":
        return {
            "query": query,
            "type": "File Hash",
            "threat_level": random.choice(threat_levels),
            "positives": random.randint(0, 70),
            "total_scans": 70,
            "file_type": random.choice(["PE32", "ELF", "PDF", "DOC", "ZIP"]),
            "file_size": random.randint(1000, 10000000),
            "first_seen": (datetime.utcnow() - timedelta(days=random.randint(0, 365))).strftime("%Y-%m-%d"),
            "tags": random.sample(["ransomware", "trojan", "worm", "backdoor"], 
                                 random.randint(1, 3))
        }
    
    return {"error": "Invalid query type"}

@app.route('/visualizations')
def visualizations():
    """Visualizations page"""
    # Generate mock data for visualizations
    # Threat level trend over time (last 30 days)
    dates = [(datetime.utcnow() - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(29, -1, -1)]
    threat_trend = {
        "dates": dates,
        "low": [random.randint(50, 150) for _ in range(30)],
        "medium": [random.randint(30, 100) for _ in range(30)],
        "high": [random.randint(10, 50) for _ in range(30)],
        "critical": [random.randint(0, 20) for _ in range(30)]
    }
    
    # Top threat sources
    sources = [feed.name for feed in threat_feeds]
    source_counts = [feed.threat_count for feed in threat_feeds]
    
    # Geolocation data (mock)
    countries = ["United States", "China", "Russia", "Germany", "Brazil", "India", "France", "Japan"]
    country_counts = [random.randint(100, 1000) for _ in range(len(countries))]
    
    return render_template('visualizations.html',
                          threat_trend=threat_trend,
                          sources=sources,
                          source_counts=source_counts,
                          countries=countries,
                          country_counts=country_counts)

@app.route('/api/threat_stats')
def api_threat_stats():
    """API endpoint for threat statistics"""
    total_indicators = len(indicators)
    
    threat_levels = defaultdict(int)
    for indicator in indicators:
        threat_levels[indicator.threat_level] += 1
    
    indicator_types = defaultdict(int)
    for indicator in indicators:
        indicator_types[indicator.indicator_type] += 1
    
    # Recent activity (last 24 hours)
    twenty_four_hours_ago = datetime.utcnow() - timedelta(hours=24)
    recent_indicators = [i for i in indicators if i.last_seen > twenty_four_hours_ago]
    
    return jsonify({
        "total_indicators": total_indicators,
        "threat_levels": dict(threat_levels),
        "indicator_types": dict(indicator_types),
        "recent_activity": len(recent_indicators)
    })

@app.route('/api/threat_trend')
def api_threat_trend():
    """API endpoint for threat trend data"""
    # Simulate trend data for the last 30 days
    dates = [(datetime.utcnow() - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(29, -1, -1)]
    data = {
        "dates": dates,
        "low": [random.randint(50, 150) for _ in range(30)],
        "medium": [random.randint(30, 100) for _ in range(30)],
        "high": [random.randint(10, 50) for _ in range(30)],
        "critical": [random.randint(0, 20) for _ in range(30)]
    }
    return jsonify(data)

@app.route('/export')
def export_data():
    """Export indicators to CSV"""
    # In a real implementation, this would generate a CSV file
    # For demo, we'll just return JSON
    export_data = []
    for indicator in indicators:
        export_data.append({
            "type": indicator.indicator_type,
            "value": indicator.value,
            "threat_level": indicator.threat_level,
            "first_seen": indicator.first_seen.isoformat(),
            "last_seen": indicator.last_seen.isoformat(),
            "tags": json.loads(indicator.tags),
            "source": indicator.source_feed
        })
    
    return jsonify(export_data)

if __name__ == '__main__':
    print("Starting Cyber Threat Intelligence Dashboard...")
    print("Visit http://localhost:5000 to access the dashboard")
    app.run(host='localhost', port=5000, debug=False)