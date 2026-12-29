import abc
import contextlib
import typing

import pydantic
from sqlalchemy import orm
from sqlalchemy.ext import asyncio as sa_asyncio

from rls import session


class ContextGetter(abc.ABC):
    @abc.abstractmethod
    def get_context(self, *args, **kwargs) -> pydantic.BaseModel | None:
        """Abstract method to get context"""


class RlsSessioner:
    def __init__(self, sessionmaker: orm.sessionmaker, context_getter: ContextGetter):
        if not issubclass(sessionmaker.class_, session.RlsSession):
            raise TypeError(
                f"sessionmaker class {sessionmaker.class_.__name__} must be RlsSession or a subclass of RlsSession"
            )

        self.session_maker: orm.sessionmaker[session.RlsSession] = sessionmaker
        self.context_getter: ContextGetter = context_getter

    @contextlib.contextmanager
    def __call__(self, *args: typing.Any, **kwargs: typing.Any):
        context = self.context_getter.get_context(*args, **kwargs)
        session = self.session_maker(context=context)
        try:
            yield session
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


class AsyncRlsSessioner:
    def __init__(
        self,
        sessionmaker: sa_asyncio.async_sessionmaker,
        context_getter: ContextGetter,
    ):
        if not issubclass(sessionmaker.class_, session.AsyncRlsSession):
            raise TypeError(
                f"sessionmaker class {sessionmaker.class_.__name__} must be AsyncRlsSession or a subclass of AsyncRlsSession"
            )

        self.session_maker: sa_asyncio.async_sessionmaker[session.AsyncRlsSession] = (
            sessionmaker
        )
        self.context_getter: ContextGetter = context_getter

    @contextlib.asynccontextmanager
    async def __call__(self, *args: typing.Any, **kwargs: typing.Any):
        context = self.context_getter.get_context(*args, **kwargs)
        session = self.session_maker(context=context)
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


# For Fastapi. Starlette is an optional dependency, only needed by these functions.


def fastapi_dependency_function(sessioner: RlsSessioner):
    import starlette.requests

    def dependency_function(request: starlette.requests.Request):
        with sessioner(request=request) as session:
            yield session

    return dependency_function


def async_fastapi_dependency_function(sessioner: AsyncRlsSessioner):
    import starlette.requests

    async def dependency_function(request: starlette.requests.Request):
        async with sessioner(request=request) as session:
            yield session

    return dependency_function
