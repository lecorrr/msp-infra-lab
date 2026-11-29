class MspToolsError(Exception):
    """Base class for every error raised by msptools."""


class ConfigError(MspToolsError):
    """An input file or argument is invalid."""


class RemoteError(MspToolsError):
    """A host could not be reached or a remote command failed."""


class ApiError(MspToolsError):
    """A device API rejected a request or answered with something unexpected."""
