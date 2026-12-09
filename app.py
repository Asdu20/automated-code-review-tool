
import os
import ast
import re
import csv
import io

from flask import Flask, request, render_template_string, Response
from dotenv import load_dotenv
from google import genai
from google.genai import types

load_dotenv()

app = Flask(__name__)
last_report = []

LANGUAGES = ["Python", "Java", "C", "C++", "JavaScript"]

# ---------------- STATIC ANALYSIS ----------------

def analyze_code(code, language):
    findings = []

    def add(level, title, detail, line="—"):
        findings.append({
            "severity": level,
            "title": title,
            "detail": detail,
            "line": line
        })

    if not code.strip():
        add("Warning", "Empty code", "Enter some source code.")
        return findings

    for number, line in enumerate(code.splitlines(), 1):
        if len(line) > 120:
            add("Info", "Long line", "Consider splitting this line.", number)

        if "TODO" in line or "FIXME" in line:
            add("Info", "Pending task", "This comment indicates unfinished work.", number)

    if language == "Python":
        try:
            tree = ast.parse(code)

            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    name = ""
                    if isinstance(node.func, ast.Name):
                        name = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        name = node.func.attr

                    if name in ("eval", "exec"):
                        add("High", "Risky dynamic execution",
                            f"{name}() can execute dynamically supplied code.",
                            getattr(node, "lineno", "—"))

                if isinstance(node, ast.ExceptHandler) and node.type is None:
                    add("Medium", "Bare except",
                        "Catch specific exceptions instead.",
                        getattr(node, "lineno", "—"))

        except SyntaxError as error:
            add("High", "Python syntax error", error.msg, error.lineno or "—")

    elif language == "JavaScript":
        checks = [
            (r"\beval\s*\(", "High", "eval() usage",
             "Avoid executing untrusted code."),
            (r"\.innerHTML\s*=", "Medium", "innerHTML assignment",
             "Sanitize untrusted content or use safer DOM methods."),
            (r"\bdocument\.write\s*\(", "Medium", "document.write() usage",
             "Consider safer DOM methods.")
        ]

        for pattern, level, title, detail in checks:
            for match in re.finditer(pattern, code):
                line = code[:match.start()].count("\n") + 1
                add(level, title, detail, line)

    elif language in ("C", "C++"):
        checks = [
            (r"\bgets\s*\(", "High", "Unsafe gets()",
             "gets() does not check input buffer size."),
            (r"\bstrcpy\s*\(", "Medium", "strcpy() usage",
             "Check destination buffer capacity."),
            (r"\bsprintf\s*\(", "Medium", "sprintf() usage",
             "Consider bounded formatting with snprintf().")
        ]

        for pattern, level, title, detail in checks:
            for match in re.finditer(pattern, code):
                line = code[:match.start()].count("\n") + 1
                add(level, title, detail, line)

    elif language == "Java":
        checks = [
            (r"\bcatch\s*\(\s*Exception\b", "Medium",
             "Broad exception handling",
             "Catch specific exception types where possible."),
            (r"\bSystem\.exit\s*\(", "Info",
             "System.exit() usage",
             "Check whether terminating the application is necessary.")
        ]

        for pattern, level, title, detail in checks:
            for match in re.finditer(pattern, code):
                line = code[:match.start()].count("\n") + 1
                add(level, title, detail, line)

    return findings


# ---------------- GEMINI AI REVIEW ----------------

def ai_review(code, language):
    api_key = os.getenv("GEMINI_API_KEY")

    if not api_key:
        return "API key missing. Check your .env file."

    try:
        client = genai.Client(api_key=api_key)

        prompt = f"""
Review this {language} code as a software code reviewer.

Give a SHORT report using these headings:
1. Code Summary
2. Bugs and Errors
3. Security Issues
4. Improvements
5. Final Verdict

Use simple language. Mention only issues supported by the code.
If no issue is visible, say so. Do not claim you executed the code.
Keep the complete answer under 250 words.

CODE:
{code}
"""

        response = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=prompt,
            config=types.GenerateContentConfig(
                temperature=0.2,
                max_output_tokens=450
            )
        )

        return response.text or "AI returned an empty response."

    except Exception as error:
        return "AI review error: " + str(error)[:500]


# ---------------- HTML DASHBOARD ----------------

HTML = r"""
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CodeGuard AI</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0b1020;color:#e8ecf7;font-family:Arial,sans-serif}
header{padding:22px 6%;border-bottom:1px solid #29334c;display:flex;justify-content:space-between;align-items:center}
.logo{font-size:23px;font-weight:bold;color:#91a0ff}
.logo span{color:white}
.tag{font-size:12px;color:#bac5dc;background:#19223a;padding:8px 12px;border-radius:20px}
main{max-width:1100px;margin:35px auto;padding:0 20px}
h1{font-size:32px;margin-bottom:8px}
.sub,.muted{color:#9ba8c4}
.sub{margin-bottom:28px}
.panel{background:#121a2e;border:1px solid #293650;border-radius:13px;padding:22px;margin-bottom:22px}
.row{display:flex;gap:15px;align-items:center;flex-wrap:wrap;margin-bottom:15px}
label{font-size:14px;color:#bac5dc}
select{background:#0b1224;color:white;border:1px solid #35415d;padding:11px;border-radius:7px}
textarea{width:100%;min-height:250px;background:#080e1c;color:#dce5ff;border:1px solid #303c59;border-radius:9px;padding:16px;font-family:Consolas,monospace;font-size:14px;resize:vertical;line-height:1.6}
button{background:#6578ff;color:white;border:0;border-radius:8px;padding:13px 22px;font-weight:bold;cursor:pointer}
button:hover{background:#8290ff}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:20px 0}
.stat{background:#17213a;border:1px solid #2b3855;padding:18px;border-radius:10px}
.stat strong{display:block;font-size:25px;margin-top:7px}
.muted{font-size:13px}
.finding{padding:15px;border-bottom:1px solid #29344d}
.finding:last-child{border:0}
.severity{font-size:11px;padding:5px 8px;border-radius:5px;background:#283653;color:#dce5ff}
.High{background:#542b38;color:#ffb5c2}
.Medium,.Warning{background:#554525;color:#ffdc91}
.Info{background:#263b58;color:#b9d7ff}
.ai{white-space:pre-wrap;line-height:1.7;color:#dce5ff;font-size:14px}
a{color:#aebaff}
footer{text-align:center;color:#7785a3;padding:25px;font-size:12px}
@media(max-width:650px){.stats{grid-template-columns:1fr}h1{font-size:27px}}
</style>
</head>
<body>
<header>
 <div class="logo">CodeGuard <span>AI</span></div>
 <div class="tag">BCA3441 | Automated Code Review Tool</div>
</header>

<main>
<h1>Automated Code Review</h1>
<p class="sub">Analyze code, detect potential issues and get AI-powered suggestions.</p>

<form method="POST" action="/review">
<div class="panel">
 <div class="row">
  <label for="language">Programming Language</label>
  <select name="language" id="language">
   {% for lang in languages %}
   <option value="{{lang}}" {% if lang == selected_language %}selected{% endif %}>{{lang}}</option>
   {% endfor %}
  </select>
 </div>

 <label for="code">Paste your source code</label>
 <textarea id="code" name="code" placeholder="Paste your code here..." required>{{code}}</textarea>

 <div class="row" style="margin-top:17px">
  <button type="submit">Run Code Review</button>
  <span class="muted">Static checks + Gemini AI analysis</span>
 </div>
</div>
</form>

{% if reviewed %}
<div class="stats">
 <div class="stat"><span class="muted">Total Findings</span><strong>{{findings|length}}</strong></div>
 <div class="stat"><span class="muted">High Severity</span><strong>{{high_count}}</strong></div>
 <div class="stat"><span class="muted">Language</span><strong style="font-size:20px">{{selected_language}}</strong></div>
</div>

<div class="panel">
 <h2>Static Analysis Report</h2>
 {% if findings %}
  {% for item in findings %}
  <div class="finding">
   <span class="severity {{item.severity}}">{{item.severity}}</span>
   <strong style="margin-left:8px">{{item.title}}</strong>
   <p class="muted">{{item.detail}}</p>
   <span class="muted">Line: {{item.line}}</span>
  </div>
  {% endfor %}
 {% else %}
  <p>No issues detected by the basic static checks.</p>
 {% endif %}
</div>

<div class="panel">
 <h2>Gemini AI Review</h2>
 <p class="muted">AI-generated suggestions. Check them before changing your code.</p>
 <div class="ai">{{ai_result}}</div>
</div>

<p><a href="/report.csv">Download Static Report (CSV)</a></p>
{% endif %}
</main>

<footer>CodeGuard AI · Academic Project Prototype · BCA3441</footer>
</body>
</html>
"""


# ---------------- FLASK ROUTES ----------------

@app.route("/", methods=["GET"])
def home():
    return render_template_string(
        HTML,
        languages=LANGUAGES,
        selected_language="Python",
        code="",
        reviewed=False,
        findings=[],
        high_count=0,
        ai_result=""
    )


@app.route("/review", methods=["POST"])
def review():
    global last_report

    code = request.form.get("code", "")
    language = request.form.get("language", "Python")

    if language not in LANGUAGES:
        language = "Python"

    if len(code) > 12000:
        findings = [{
            "severity": "Warning",
            "title": "Code too long",
            "detail": "Please keep the code below 12,000 characters.",
            "line": "—"
        }]
        ai_result = "AI review skipped because the code is too long."
    else:
        findings = analyze_code(code, language)
        ai_result = ai_review(code, language)

    last_report = findings

    return render_template_string(
        HTML,
        languages=LANGUAGES,
        selected_language=language,
        code=code,
        reviewed=True,
        findings=findings,
        high_count=sum(1 for x in findings if x["severity"] == "High"),
        ai_result=ai_result
    )


@app.route("/report.csv")
def download_report():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Severity", "Issue", "Description", "Line"])

    for item in last_report:
        writer.writerow([
            item["severity"],
            item["title"],
            item["detail"],
            item["line"]
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
            "attachment; filename=code_review_report.csv"
        }
    )


if __name__ == "__main__":
    print("CodeGuard AI is starting...")
    app.run(host="0.0.0.0", port=5000, debug=False)