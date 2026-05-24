from __future__ import annotations

from flask import Flask, render_template, request
from password_analyzer import analyze_password

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def index():
    analysis = None
    password_preview = ""

    if request.method == "POST":
        password = request.form.get("password", "")
        username = request.form.get("username", "")
        email = request.form.get("email", "")
        name = request.form.get("name", "")

        personal_inputs = [username, email, name]
        analysis = analyze_password(password, personal_inputs=personal_inputs).to_dict()

        password_preview = "•" * min(len(password), 24)
        if len(password) > 24:
            password_preview += "…"

    return render_template("index.html", analysis=analysis, password_preview=password_preview)


if __name__ == "__main__":
    # Local development server only. Do not deploy this app publicly for real password testing.
    app.run(host="127.0.0.1", port=5000, debug=False)
