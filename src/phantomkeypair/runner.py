"""Flag-parsing command line runner for the Phantom keypair recovery tool."""

import argparse
import json
import sys

from . import __version__
from .recovery import (
    DEFAULT_ITERATIONS,
