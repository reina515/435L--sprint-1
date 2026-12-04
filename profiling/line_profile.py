import sys

from line_profiler import LineProfiler

from workload import WORKLOADS, setup


# the functions to check line by line for each service
def targets(service):
    if service == "audit":
        from audit_service.repository import AuditLogRepository as R
        return [R.create, R._page, R.list_with_total, R.search]
    if service == "users":
        from user_service.repository import UserRepository as R
        from user_service.models import _decrypt_cached
        return [R.create, R.list_with_total, getattr(_decrypt_cached, '__wrapped__', _decrypt_cached)]
    from notification_service.repository import NotificationRepository as R
    return [R.create, R._page]


if __name__ == "__main__":
    svc = sys.argv[1] if len(sys.argv) > 1 else "audit"
    iters = int(sys.argv[2]) if len(sys.argv) > 2 else 100
    if svc not in WORKLOADS:
        print(f"unknown service '{svc}'. choose: {', '.join(WORKLOADS)}")
        sys.exit(1)
    setup()
    lp = LineProfiler()
    for fn in targets(svc):
        lp.add_function(fn)
    lp.runcall(WORKLOADS[svc], iters)
    lp.print_stats(stripzeros=True)
