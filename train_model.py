
import os
import joblib

from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression


# Educational starter dataset
# 1 = Phishing, 0 = Legitimate

messages = [
    # Phishing examples
    "Your bank account is suspended verify your password immediately",
    "Congratulations you won a prize click here to claim",
    "Urgent action required update your account now",
    "Your account will be blocked unless you verify your details",
    "Click this link to claim your free reward",
    "You have won a lottery send your bank details",
    "Your package is on hold pay a delivery fee now",
    "Unusual login detected confirm your password immediately",
    "Your payment failed update your card information",
    "Verify your account immediately to avoid suspension",
    "You are eligible for a free gift claim now",
    "Your account has been compromised click to secure it",
    "Send your OTP to complete the verification",
    "Limited time offer claim your cash reward",
    "Your subscription will expire pay immediately",
    "Click here to unlock your account",
    "We detected suspicious activity confirm your credentials",
    "Your tax refund is ready enter your bank details",
    "Final warning your account will be deleted today",
    "Congratulations you have been selected for a cash prize",

    # Legitimate examples
    "Your meeting is scheduled for tomorrow at ten",
    "Please find the project report attached",
    "The college library will remain closed on Sunday",
    "Your order has been shipped and is on its way",
    "The team meeting has been moved to Monday",
    "Thank you for submitting your assignment",
    "Your appointment is confirmed for tomorrow",
    "Please review the document before the deadline",
    "The examination timetable has been published",
    "Your monthly electricity bill is available",
    "The classroom lecture starts at nine",
    "Your package was successfully delivered",
    "Please attend the scheduled project discussion",
    "The office will remain closed during the holiday",
    "Your registration has been completed successfully",
    "The workshop begins next week",
    "Your application has been received",
    "Please bring your identification card tomorrow",
    "The semester results are now available",
    "Thank you for attending today's session"
]

labels = [
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0
]

# Create the machine-learning pipeline
model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            ngram_range=(1, 2),
            max_features=3000
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            class_weight="balanced"
        )
    )
])

# Train model
model.fit(messages, labels)

# Save trained model
os.makedirs("models", exist_ok=True)

joblib.dump(model, "models/phishing_model.joblib")

print("===================================")
print(" CyberShield AI - Model Training")
print("===================================")
print("Training samples:", len(messages))
print("Phishing samples:", labels.count(1))
print("Legitimate samples:", labels.count(0))
print("Model saved successfully!")
print("Location: models/phishing_model.joblib")
