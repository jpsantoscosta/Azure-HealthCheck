"""The azhc-report command."""
import argparse


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="azhc-report", description="Builds a Word report from AzHealthCheck evidence.")
    parser.parse_args(argv)
    parser.print_help()
