# calls from the asset service to the users service, wrapped in a circuit breaker
from shared.circuit_breaker import CircuitBreaker
from shared.user_client import UserServiceUnavailable, get_user as _get_user

# only "service down / timeout / 5xx" counts as a failure, a 404 (unknown owner) is a normal answer
breaker = CircuitBreaker("users_service", failure_exceptions=(UserServiceUnavailable,))


# same as shared.user_client.get_user, but fails fast with CircuitOpenError while the circuit is open
def get_user(user_id):
    return breaker.call(_get_user, user_id)
