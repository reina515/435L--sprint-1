from flask import Blueprint, request

from shared.auth import require_permission
from shared.errors import ValidationError, success
from shared.ratelimit import rate_limit
from shared.security import utc_now, validate_choice
from report_service.repository import ReportRepository

# every report is read only and only the admin and the auditor are allowed to see them
bp = Blueprint("reports", __name__)
repo = ReportRepository()


# all the reports return the same shape, plus the time the report was generated
def report(message, data):
    return success(message, data, generated_at=utc_now())


# GET /reports/summary, a few overall numbers (users, assets, open incidents...)
# the order of the decorators matters: permission first (so no token is a 401), then the rate limit
@bp.route("/reports/summary", methods=["GET"])
@require_permission("reports:summary")
@rate_limit("reports")
def summary_report():
    return report("Security summary report generated successfully", repo.summary())


# GET /reports/incidents, incidents grouped by severity and status
@bp.route("/reports/incidents", methods=["GET"])
@require_permission("reports:incidents")
@rate_limit("reports")
def incident_report():
    return report("Incident report generated successfully", repo.incidents())


# GET /reports/assets
@bp.route("/reports/assets", methods=["GET"])
@require_permission("reports:assets")
@rate_limit("reports")
def asset_report():
    return report("Asset report generated successfully", repo.assets())


# GET /reports/threats, includes the 5 most recent threats
@bp.route("/reports/threats", methods=["GET"])
@require_permission("reports:threats")
@rate_limit("reports")
def threat_report():
    return report("Threat report generated successfully", repo.threats())


# GET /reports/vulnerabilities, also lists the critical ones
@bp.route("/reports/vulnerabilities", methods=["GET"])
@require_permission("reports:vulnerabilities")
@rate_limit("reports")
def vulnerability_report():
    # optional ?severity=Critical|High|... narrows the list of critical/high items, bad value gives a 400
    # only "severity" is accepted as a query parameter, anything else is a 400
    unknown = sorted(set(request.args) - {"severity"})
    if unknown:
        raise ValidationError(f"Unknown query parameter(s): {', '.join(unknown)}",
                              {"allowed_parameters": ["severity"]})
    severity = None  # None means the default list
    if request.args.get("severity"):
        severity = validate_choice(request.args["severity"], "severity",
                                   ("Low", "Medium", "High", "Critical"))
    return report("Vulnerability report generated successfully", repo.vulnerabilities(severity))


# GET /reports/activity, built from the audit logs (logins, failed logins, top actions)
@bp.route("/reports/activity", methods=["GET"])
@require_permission("reports:activity")
@rate_limit("reports")
def activity_report():
    return report("User activity report generated successfully", repo.activity())
