"""``acmeeh admin reset-password``."""

from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from acmeeh.cli.commands.admin import run_admin
from acmeeh.cli.main import _build_parser
from acmeeh.core.types import NotificationType
from acmeeh.services.notification import NotificationService


@pytest.fixture()
def container():
    user = SimpleNamespace(id=uuid4(), username="admin", enabled=True)
    container = MagicMock()
    container.admin_user_repo.find_by_username.side_effect = {"admin": user}.get
    container.admin_service.reset_password.return_value = (user, "new-password")
    return container


def _run(container, username="admin", *, api_enabled=True, command="reset-password"):
    argv = ["-c", "config.yaml", "admin", command, "--username", username]
    if command == "create-user":
        argv += ["--email", "a@example.com"]
    args = _build_parser().parse_args(argv)
    config = MagicMock()
    config.settings.admin_api.enabled = api_enabled
    with (
        patch("acmeeh.db.init_database"),
        patch("acmeeh.app.create_app"),
        patch("acmeeh.app.context.get_container", return_value=container),
    ):
        run_admin(config, args)


def test_the_password_goes_to_stdout_only(container, capsys):
    _run(container)
    captured = capsys.readouterr()
    assert captured.out == "Username: admin\nPassword: new-password\n"
    assert captured.err == ""
    user = container.admin_user_repo.find_by_username("admin")
    container.admin_service.reset_password.assert_called_once_with(user.id)


def test_a_disabled_user_is_reported(container, capsys):
    container.admin_user_repo.find_by_username("admin").enabled = False
    _run(container)
    captured = capsys.readouterr()
    assert "disabled" in captured.err
    assert "new-password" in captured.out


def _fails(capsys, *args, **kwargs) -> str:
    with pytest.raises(SystemExit) as exc:
        _run(*args, **kwargs)
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    return captured.err


def test_unknown_user(container, capsys):
    assert "no admin user named 'nobody'" in _fails(capsys, container, "nobody")
    container.admin_service.reset_password.assert_not_called()


def test_admin_api_disabled(container, capsys):
    assert "disabled" in _fails(capsys, container, api_enabled=False)


def test_no_admin_service(container, capsys):
    container.admin_service = None
    assert "not available" in _fails(capsys, container)


def test_the_username_is_required():
    with pytest.raises(SystemExit) as exc:
        _build_parser().parse_args(["-c", "config.yaml", "admin", "reset-password"])
    assert exc.value.code == 2


@pytest.mark.parametrize("command", ["create-user", "reset-password"])
def test_the_email_is_sent_before_the_process_ends(container, capsys, command):
    """The sender is a daemon thread and nothing resumes what it leaves."""
    sent = []

    def send(*args, **kwargs):
        time.sleep(0.3)
        sent.append(args[1])

    service = NotificationService(
        MagicMock(),
        MagicMock(),
        MagicMock(enabled=True),
        MagicMock(enabled=True, disabled_types=()),
        MagicMock(render=MagicMock(return_value=("s", "b"))),
        "https://acme.example.com",
    )
    service._send_email = send
    container.notification_service = service
    user = container.admin_user_repo.find_by_username("admin")

    def act(*args):
        service.notify(
            NotificationType.ADMIN_USER_CREATED, None, {}, explicit_recipients=["a@example.com"]
        )
        return user, "new-password"

    container.admin_service.create_user.side_effect = act
    container.admin_service.reset_password.side_effect = act
    _run(container, command=command)
    assert len(sent) == 1
    assert capsys.readouterr().err == ""


def test_a_mail_server_that_does_not_answer(container, capsys):
    container.notification_service.wait_until_delivered.return_value = False
    _run(container)
    captured = capsys.readouterr()
    assert "new-password" in captured.out
    assert "not sent in time" in captured.err
