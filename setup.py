from setuptools import find_packages, setup

setup(
    name="portmap",
    version="0.1.0",
    description="Turn a raw scan into a visual host/port map, with a what-changed-since-last-scan view",
    author="Ashraful Islam Niloy",
    license="MIT",
    python_requires=">=3.10",
    packages=find_packages(exclude=("tests",)),
    entry_points={"console_scripts": ["portmap=portmap.cli:main"]},
)
