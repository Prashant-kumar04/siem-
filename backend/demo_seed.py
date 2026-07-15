import os
import sys

# Add the backend directory to sys.path so app modules can be imported
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from datetime import datetime, timezone
from passlib.context import CryptContext

from app.db.session import SessionLocal, engine, Base
from app.models import Organization, User, Assessment, ScoreResult
from app.db.seed import seed_controls

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def run_seed():
    print("Seeding database with demo data...")
    # NOTE: This script is for dev/demo purposes only. Never run against a production database!
    Base.metadata.create_all(bind=engine)
    
    with SessionLocal() as db:
        # 1. Seed controls
        seed_controls(db)
        
        # 2. Check if already seeded
        if db.query(Organization).filter_by(name="Demo Enterprise Inc.").first():
            print("Demo data already exists.")
            return

        # 3. Create Org
        org1 = Organization(
            name="Demo Enterprise Inc.",
            industry="Finance",
            size="1000-5000",
            created_at=datetime.now(timezone.utc)
        )
        org2 = Organization(
            name="Acme Healthcare",
            industry="Healthcare",
            size="500-1000",
            created_at=datetime.now(timezone.utc)
        )
        db.add_all([org1, org2])
        db.commit()

        # 4. Create User
        demo_password = os.getenv("DEMO_ADMIN_PASSWORD", "CHANGE_ME_DEMO_ONLY")
        user = User(
            org_id=org1.id,
            email="admin@demo.com",
            password_hash=pwd_context.hash(demo_password),
            role="admin",
            created_at=datetime.now(timezone.utc)
        )
        db.add(user)
        db.commit()

        # 5. Create Assessment
        assessment = Assessment(
            org_id=org1.id,
            created_by_id=user.id,
            status="completed",
            rubric_version="2026.07",
            created_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc)
        )
        db.add(assessment)
        db.commit()

        # 6. Add varied scores to demonstrate remediation features
        scores_data = [
            ("prevent", 90.0, "Optimized"),
            ("detect", 40.0, "Developing"),
            ("respond", 60.0, "Defined"),
            ("recover", 20.0, "Initial")
        ]
        
        overall = sum(s[1] for s in scores_data) / 4
        
        for cat, score, mat in scores_data:
            score_result = ScoreResult(
                assessment_id=assessment.id,
                category=cat,
                score=score,
                overall_score=overall,
                maturity_level=mat,
                computed_at=datetime.now(timezone.utc)
            )
            db.add(score_result)
        db.commit()
        
        print("Demo data successfully seeded!")
        print(f"Login: admin@demo.com / {demo_password}")
        if demo_password == "CHANGE_ME_DEMO_ONLY":
            print("WARNING: Using default demo password. Do NOT use in production!")

if __name__ == "__main__":
    run_seed()
