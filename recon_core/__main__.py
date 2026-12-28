"""Module entrypoint allowing `python -m recon_core`."""

import asyncio

from recon_core.pipeline import main

if __name__ == "__main__":
    asyncio.run(main())
