from scanengine import tools


def make_exe(directory, name):
    path = directory / name
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    return path


def test_inventory_finds_binaries_in_search_path(tmp_path):
    make_exe(tmp_path, "nmap")
    make_exe(tmp_path, "testssl.sh")
    infos = tools.inventory(search=str(tmp_path))
    assert infos["nmap"].path == str(tmp_path / "nmap")
    assert infos["testssl"].path == str(tmp_path / "testssl.sh")   # alternate binary name
    assert infos["nuclei"].path is None


def test_only_raw_socket_tools_can_be_privileged(tmp_path):
    make_exe(tmp_path, "nuclei")
    assert tools.inventory(search=str(tmp_path))["nuclei"].privileged is False


def test_paths_drops_missing(tmp_path):
    make_exe(tmp_path, "nmap")
    assert tools.paths(tools.inventory(search=str(tmp_path))) == {"nmap": str(tmp_path / "nmap")}
