"""The scan console: a localhost-only web front end for the engine.

The app never calls a scanning tool: it starts `python -m scanengine.cli run …` as a child
process (app/manager.py, Task 3) and reads the run folder the engine writes."""
