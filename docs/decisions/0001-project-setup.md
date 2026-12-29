# 1. Project setup

## Context

The project will grow from a data pipeline to several models, an API and a daily job. It needs a reproducible environment and automatic checks from the start, and tests, notebooks and the API must be able to share code.

## Options

- **Environment:** uv, Poetry, or pip with a requirements file.
- **Layout:** an installable package under `src/`, or standalone scripts.
- **Checks:** run by hand, or run automatically on every pull request.

## Choice

uv with a committed lockfile, a `src/` package, and Ruff and pytest run by GitHub Actions on every pull request and every update to `main`.

## Why

- uv manages the Python version, dependencies and lockfile in one tool, so local and CI runs use the same package versions.
- An installed package can be imported the same way from tests, notebooks and the API.
- Automatic checks catch mistakes that are easy to miss locally, such as a file that was never committed.

The cost is some extra structure and a pull request for each change, even with a single developer.

## What would change our mind

- A dependency that uv can't install reliably, such as a GPU library that needs another package manager.
- Checks that become slow enough to discourage small pull requests. We would then split fast and slow tests.
