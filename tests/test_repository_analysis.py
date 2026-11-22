import uuid

import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base import Base
from app.db.github import GitHubInstallation, GitHubRepository
from app.db.project import Project
from app.db.project_membership import ProjectMembership
from app.db.repository_analysis_job import RepositoryAnalysisJob
from app.db.user import User
from app.services.repository_analyzer import (
  build_architecture_profile,
  select_analysis_files,
)


def test_select_analysis_files_is_bounded_and_excludes_secrets():
  tree = [
    {"type": "blob", "path": "requirements.txt", "size": 100},
    {"type": "blob", "path": "pyproject.toml", "size": 200},
    {"type": "blob", "path": ".env", "size": 20},
    {"type": "blob", "path": "secrets/config.yaml", "size": 20},
    {"type": "blob", "path": ".github/secrets/setup.yaml", "size": 20},
    {"type": "blob", "path": ".github/workflows/ci.yml", "size": 300},
    {"type": "tree", "path": "src"},
  ]

  selected = select_analysis_files(tree)

  paths = {item["path"] for item in selected}
  assert "requirements.txt" in paths
  assert "pyproject.toml" in paths
  assert ".github/workflows/ci.yml" in paths
  assert ".env" not in paths
  assert "secrets/config.yaml" not in paths
  assert ".github/secrets/setup.yaml" not in paths


def test_architecture_profile_is_evidence_linked_and_runtime_aware():
  profile = build_architecture_profile(
    repository={
      "id": 123,
      "full_name": "example/portfolio",
      "html_url": "https://github.com/example/portfolio",
      "default_branch": "main",
      "visibility": "private",
    },
    commit_sha="a" * 40,
    tree=[
      {"type": "blob", "path": "app/main.py", "size": 300},
      {"type": "blob", "path": "requirements.txt", "size": 120},
      {"type": "blob", "path": "docker-compose.yml", "size": 500},
      {"type": "blob", "path": ".github/workflows/ci.yml", "size": 400},
    ],
    files=[
      {
        "path": "requirements.txt",
        "sha": "b" * 40,
        "content": "fastapi\nsqlalchemy\npsycopg\nredis\n",
      },
      {
        "path": "docker-compose.yml",
        "sha": "c" * 40,
        "content": "services:\n  api:\n    image: example/api\n",
      },
      {
        "path": ".github/workflows/ci.yml",
        "sha": "d" * 40,
        "content": "name: CI\njobs:\n  test:\n",
      },
    ],
    unavailable_files=[".env.example"],
    tree_truncated=False,
  )

  assert profile["repository"]["commit_sha"] == "a" * 40
  assert "FastAPI" in profile["architecture"]["frameworks"]
  assert "PostgreSQL" in profile["architecture"]["databases"]
  assert "Redis" in profile["architecture"]["databases"]
  assert profile["architecture"]["infrastructure"]["compose"] is True
  assert profile["architecture"]["ci_cd"]["providers"] == ["GitHub Actions"]
  assert profile["observability"]["metrics"]["runtime_verified"] is False
  assert any(
    item["integration"] == "prometheus"
    for item in profile["recommendations"]
  )
  assert profile["connector_registry"]
  assert any(
    item["kind"] == "repository_file"
    for item in profile["evidence"]
  )
  assert any(
    "runtime" in limitation.lower()
    for limitation in profile["analysis"]["limitations"]
  )


@pytest.mark.asyncio
async def test_repository_analysis_job_creation_is_project_scoped(tmp_path):
  engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'analysis.sqlite3'}")

  @event.listens_for(engine.sync_engine, "connect")
  def enable_sqlite_foreign_keys(connection, _connection_record):
    cursor = connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

  async with engine.begin() as connection:
    await connection.run_sync(Base.metadata.create_all)

  session_factory = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
  )
  async with session_factory() as session:
    owner = User(
      email="owner@example.com",
      display_name="Owner",
      password_hash="test",
      email_verified=True,
    )
    other = User(
      email="other@example.com",
      display_name="Other",
      password_hash="test",
      email_verified=True,
    )
    session.add_all([owner, other])
    await session.flush()
    project = Project(name="Portfolio")
    project.memberships = [
      ProjectMembership(project_id=project.id, user_id=owner.id, role="owner"),
    ]
    session.add(project)
    await session.flush()
    installation = GitHubInstallation(
      project_id=project.id,
      installation_id=123,
      account_login="example",
      status="active",
    )
    session.add(installation)
    await session.flush()
    repository = GitHubRepository(
      project_id=project.id,
      installation_id=installation.id,
      github_repo_id=456,
      full_name="example/portfolio",
      owner="example",
      html_url="https://github.com/example/portfolio",
      status="active",
    )
    session.add(repository)
    await session.commit()

  from app.services.repository_analysis_service import enqueue_repository_analysis

  async with session_factory() as session:
    owner_record = await session.get(User, owner.id)
    job, created = await enqueue_repository_analysis(
      session,
      project.id,
      456,
      owner_record,
    )
    assert created is True
    assert job.project_id == project.id
    assert job.status == "pending"

    existing, created_again = await enqueue_repository_analysis(
      session,
      project.id,
      456,
      owner_record,
    )
    assert created_again is False
    assert existing.id == job.id

  await engine.dispose()
