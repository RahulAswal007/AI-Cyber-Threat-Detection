
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.database import get_db
from app.security.jwt import verify_token
from app.models.user import User

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db)
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if credentials is None:
        raise credentials_exception

    token = credentials.credentials
    payload = verify_token(token)

    if payload is None:
        raise credentials_exception

    user_id = payload.get("sub")
    if not user_id:
        raise credentials_exception

    user = db.query(User).filter(User.id == user_id).first()

    if user is None:
        raise credentials_exception

    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="User account is deactivated. Contact system administrator."
        )

    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != "admin":
        raise HTTPException(
            status_code=403,
            detail="Access denied. Administrator privileges are required."
        )
    return current_user


def require_admin_or_subadmin(
    current_user: User = Depends(get_current_user)
) -> User:
    if current_user.role not in ("admin", "analyst"):
        raise HTTPException(
            status_code=403,
            detail="Access denied. Elevated privileges required."
        )
    return current_user


def require_write_access(
    current_user: User = Depends(get_current_user)
) -> User:
    if current_user.role == "analyst":
        raise HTTPException(
            status_code=403,
            detail="Permission Denied: Analyst (Sub-Admin) role has Read-Only access. Modifying configurations or rules is restricted."
        )
    return current_user


def get_optional_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db)
):
    if credentials is None:
        return None

    try:
        payload = verify_token(credentials.credentials)

        if not payload or not payload.get("sub"):
            return None

        user = db.query(User).filter(
            User.id == payload["sub"]
        ).first()

        if user is None or not user.is_active:
            return None

        return user

    except Exception:
        return None
