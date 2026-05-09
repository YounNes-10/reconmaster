#!/usr/bin/env python3
"""
Setup script for ReconMaster
Install: pip3 install .
"""

from setuptools import setup, find_packages

setup(
    name="reconmaster",
    version="1.0.0",
    author="YNS",
    description="🔍 ReconMaster — A comprehensive reconnaissance & information gathering tool",
    long_description=open("README.md", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    url="https://github.com/YOUR_USERNAME/reconmaster",
    py_modules=["recon_tool"],
    python_requires=">=3.6",
    entry_points={
        "console_scripts": [
            "reconmaster=recon_tool:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
        "Environment :: Console",
    ],
    keywords="recon reconnaissance pentesting security whois dns",
)
