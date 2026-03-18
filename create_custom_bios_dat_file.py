from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from io import BytesIO
import json
from pathlib import Path
import re
from typing import ClassVar, Optional, Union
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit
from zipfile import ZipFile
from bs4 import BeautifulSoup
from lxml import etree
from lxml.etree import Element, ElementTree, SubElement
import requests

BIOS_DAT_FILE_VERSION = "1.0.0"
OUTPUT_FILE = Path(__file__).parent.resolve() / "BIOS Collection.dat"


@dataclass
class BIOSFile:
    sources: set[str]
    filename: str
    md5: Optional[str]
    sha1: Optional[str]
    crc: Optional[str]
    size: Optional[str]
    additional_fields: dict[str, set[str]]


def create_starter_xml_tree():
    root = Element("datafile")
    header = SubElement(root, "header")

    name = SubElement(header, "name")
    name.text = "BIOS Collection"
    description = SubElement(header, "description")
    description.text = "Custom DAT with filenames and MD5 hashes of files in various BIOS lists"
    version = SubElement(header, "version")
    version.text = BIOS_DAT_FILE_VERSION
    date = SubElement(header, "date")
    date.text = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    author = SubElement(header, "author")
    author.text = "Darrow"
    homepage = SubElement(header, "homepage")
    homepage.text = "https://github.com/RomVault/RVWorld"
    url = SubElement(header, "url")
    url.text = "https://github.com/RomVault/RVWorld"
    romvault = SubElement(header, "romvault")
    romvault.set("forcepacking", "fileonly")

    return root


class Extractor(ABC):
    FULL_SOURCE: ClassVar[str]
    SIMPLE_SOURCE: ClassVar[str]
    URLS: ClassVar[tuple[str, ...]]

    DAT_FILE_MATCH_KEYS = ("md5", "sha1", "crc", "size")
    MD5_HASH_REGEX = re.compile(r"^[a-f0-9]{32}$")
    SHA1_HASH_REGEX = re.compile(r"^[a-f0-9]{40}$")
    CRC_HASH_REGEX = re.compile(r"^[a-f0-9]{8}$")
    SIZE_REGEX = re.compile(r"^[0-9]+$")

    GITHUB_URL = "https://github.com/"

    CLRMAMEPRO_COMMENT_PREFIX = "comment "
    CLRMAMEPRO_SYSTEM_PREFIX = "name "
    CLRMAMEPRO_DESCRIPTION_PREFIX = "description "
    CLRMAMEPRO_RELEASE_YEAR_PREFIX = "releaseyear "
    CLRMAMEPRO_DEVELOPER_PREFIX = "developer "
    CLRMAMEPRO_ROM_PREFIX = "rom ( "
    CLRMAMEPRO_ROM_SUFFIX = " )"
    CLRMAMEPRO_FIELD_REGEX = re.compile(r'[^\s"]+|"[^"]*"')

    DAT_GAME_TAGS = ("game", "machine")
    DAT_FILE_TAGS = ("disk", "rom")

    @abstractmethod
    def extract_bios(self) -> list[BIOSFile]: ...

    def create_additional_fields_key(self, key: str) -> str:
        return f"{self.SIMPLE_SOURCE}_{key}"

    @staticmethod
    def get_response_from_url(url: str) -> requests.Response:
        response = requests.get(url)
        assert response.status_code == 200
        return response

    def get_soup_from_url(self, url: str) -> BeautifulSoup:
        return BeautifulSoup(self.get_response_from_url(url).text, "html.parser")

    def get_text_from_url(self, url: str) -> str:
        return self.get_response_from_url(url).text

    def get_text_for_zip_file_url(self, url: str) -> bytes:
        response = self.get_response_from_url(url)
        zip_data = BytesIO(response.content)

        with ZipFile(zip_data) as myzip:
            with myzip.open(Path(unquote(urlsplit(url).path)).with_suffix(".xml").name) as file:
                content = file.read()

        return content

    @staticmethod
    def create_raw_file_github_link(link: str) -> str:
        split_link = urlsplit(link)
        split_link = split_link._replace(netloc="raw.githubusercontent.com")
        link_path = Path(split_link.path)
        link_path_parts = link_path.parts
        i = link_path_parts.index("blob")
        split_link = split_link._replace(path=str(Path(*link_path_parts[:i], "refs", "heads", *link_path_parts[i + 1 :])))
        return urlunsplit(split_link)

    def parse_clrmamepro_dat_file(self, dat: str) -> list[BIOSFile]:
        bios: list[BIOSFile] = []
        current_system = current_description = current_release_year = current_developer = None
        for line in dat.split("\n"):
            line = line.strip()
            if line == "":
                current_system = current_description = current_release_year = current_developer = None
                continue
            if line.startswith(self.CLRMAMEPRO_COMMENT_PREFIX):
                current_system = line[len(self.CLRMAMEPRO_COMMENT_PREFIX) :].strip('"')
                continue
            if line.startswith(self.CLRMAMEPRO_SYSTEM_PREFIX):
                current_system = line[len(self.CLRMAMEPRO_SYSTEM_PREFIX) :].strip('"')
                continue
            if line.startswith(self.CLRMAMEPRO_DESCRIPTION_PREFIX):
                current_description = line[len(self.CLRMAMEPRO_DESCRIPTION_PREFIX) :].strip('"')
                continue
            if line.startswith(self.CLRMAMEPRO_RELEASE_YEAR_PREFIX):
                current_release_year = line[len(self.CLRMAMEPRO_RELEASE_YEAR_PREFIX) :].strip('"')
                continue
            if line.startswith(self.CLRMAMEPRO_DEVELOPER_PREFIX):
                current_developer = line[len(self.CLRMAMEPRO_DEVELOPER_PREFIX) :].strip('"')
                continue
            if not line.startswith(self.CLRMAMEPRO_ROM_PREFIX):
                continue

            line = line[len(self.CLRMAMEPRO_ROM_PREFIX) : -len(self.CLRMAMEPRO_ROM_SUFFIX)]
            fields = re.findall(self.CLRMAMEPRO_FIELD_REGEX, line)
            assert len(fields) % 2 == 0

            filename = md5 = sha1 = crc = size = None
            for i in range(len(fields) // 2):
                key, value = fields[i * 2].strip('"'), fields[(i * 2) + 1].strip('"')
                if key == "name":
                    filename = value
                elif key in self.DAT_FILE_MATCH_KEYS:
                    value = value.lower()
                    if key == "md5" and re.match(self.MD5_HASH_REGEX, value):
                        md5 = value
                    elif key == "sha1" and re.match(self.SHA1_HASH_REGEX, value):
                        sha1 = value
                    elif key == "crc" and re.match(self.CRC_HASH_REGEX, value):
                        crc = value
                    elif key == "size" and re.match(self.SIZE_REGEX, value):
                        size = value
                else:
                    additional_fields[self.create_additional_fields_key(key)] = set([value])
            if filename is None or (md5 is None and sha1 is None and crc is None):
                continue

            additional_fields: dict[str, set[str]] = {}
            if current_system:
                additional_fields[self.create_additional_fields_key("system")] = set([current_system])
            if current_description:
                additional_fields[self.create_additional_fields_key("description")] = set([current_description])
            if current_release_year:
                additional_fields[self.create_additional_fields_key("release_year")] = set([current_release_year])
            if current_developer:
                additional_fields[self.create_additional_fields_key("developer")] = set([current_developer])
            bios.append(
                BIOSFile(
                    sources=set([self.FULL_SOURCE]),
                    filename=filename,
                    md5=md5,
                    sha1=sha1,
                    crc=crc,
                    size=size,
                    additional_fields=additional_fields
                )
            )
        return bios


class LibretroMAMEBIOSExtractor(Extractor):
    FULL_SOURCE = "Libretro MAME BIOS DAT"
    SIMPLE_SOURCE = "libretromamebios"
    URLS = (
        "https://raw.githubusercontent.com/libretro/libretro-database/refs/heads/master/metadat/mame/MAME%20BIOS.dat",
    )

    def extract_bios(self) -> list[BIOSFile]:
        dat = self.get_text_from_url(self.URLS[0])
        bios = self.parse_clrmamepro_dat_file(dat)
        for b in bios:
            assert self.create_additional_fields_key("system") in b.additional_fields
        return bios


class LibretroSystemExtractor(Extractor):
    FULL_SOURCE = "Libretro System DAT"
    SIMPLE_SOURCE = "libretrosystem"
    URLS = ("https://raw.githubusercontent.com/libretro/libretro-database/refs/heads/master/dat/System.dat",)

    def extract_bios(self) -> list[BIOSFile]:
        dat = self.get_text_from_url(self.URLS[0])
        bios = self.parse_clrmamepro_dat_file(dat)
        for b in bios:
            assert self.create_additional_fields_key("system") in b.additional_fields
        return bios


class PleasuredomeExtractor(Extractor):
    FULL_SOURCE = "Pleasuredome MAME BIOS and Devices DAT"
    SIMPLE_SOURCE = "pleasuredome"
    URLS = ("https://github.com/pleasuredome/pleasuredome/raw/gh-pages/mame/MAME%20{}%20ROMs%20(bios-devices).zip",)

    TARGET_MAME_VERSION = "0.286"

    def extract_bios(self) -> list[BIOSFile]:
        dat = self.get_text_for_zip_file_url(self.URLS[0].format(self.TARGET_MAME_VERSION))
        root = etree.XML(dat)

        bios: list[BIOSFile] = []
        for child in root:
            if child.tag not in self.DAT_GAME_TAGS:
                continue

            zip_name = child.attrib["name"]
            description = year = manufacturer = None
            for element in child:
                if element.tag == "description":
                    description = element.text
                    continue
                if element.tag == "year":
                    year = element.text
                    continue
                if element.tag == "manufacturer":
                    manufacturer = element.text
                    continue

            for element in child:
                if element.tag not in self.DAT_FILE_TAGS:
                    continue
                if element.attrib.get("status") == "nodump":
                    continue

                filename = element.attrib["name"]
                md5 = sha1 = crc = size = None
                if "md5" in element.attrib and re.match(self.MD5_HASH_REGEX, element.attrib["md5"]):
                    md5 = element.attrib["md5"]
                if "sha1" in element.attrib and re.match(self.SHA1_HASH_REGEX, element.attrib["sha1"]):
                    sha1 = element.attrib["sha1"]
                if "crc" in element.attrib and re.match(self.CRC_HASH_REGEX, element.attrib["crc"]):
                    crc = element.attrib["crc"]
                if "size" in element.attrib and re.match(self.CRC_HASH_REGEX, element.attrib["size"]):
                    size = element.attrib["size"]
                if md5 is None and sha1 is None and crc is None:
                    continue

                additional_fields = {self.create_additional_fields_key("zip_name"): set([zip_name])}
                if description:
                    additional_fields[self.create_additional_fields_key("description")] = set([description])
                if year:
                    additional_fields[self.create_additional_fields_key("year")] = set([year])
                if manufacturer:
                    additional_fields[self.create_additional_fields_key("manufacturer")] = set([manufacturer])
                bios.append(
                    BIOSFile(
                        sources=set([self.FULL_SOURCE]),
                        filename=filename,
                        md5=md5,
                        sha1=sha1,
                        crc=crc,
                        size=size,
                        additional_fields=additional_fields,
                    )
                )
            zip_name = description = year = manufacturer = None
        return bios


class RedumpExtractor(Extractor):
    FULL_SOURCE = "Redump BIOS DATs"
    SIMPLE_SOURCE = "redump"
    URLS = (
        "http://redump.org/datfile/psx-bios/",
        "http://redump.org/datfile/ps2-bios/",
        "http://redump.org/datfile/gc-bios/",
        "http://redump.org/datfile/xbox-bios/",
    )

    SYSTEMS = (
        "Sony - PlayStation",
        "Sony - PlayStation 2",
        "Nintendo - GameCube",
        "Microsoft - Xbox",
    )

    def extract_bios(self) -> list[BIOSFile]:
        assert len(self.URLS) == len(self.SYSTEMS)
        all_bios: list[BIOSFile] = []
        for s, u in zip(self.SYSTEMS, self.URLS):
            dat = self.get_text_from_url(u)
            bios = self.parse_clrmamepro_dat_file(dat)
            for b in bios:
                assert self.create_additional_fields_key("description") in b.additional_fields
                b.additional_fields[self.create_additional_fields_key("system")] = set([s])
            all_bios.extend(bios)
        return all_bios


class REGLinuxExtractor(Extractor):
    FULL_SOURCE = "REG Linux Wiki"
    SIMPLE_SOURCE = "reglinux"
    URLS = ("https://github.com/REG-Linux/website/tree/main/wiki/docs/systems",)

    YAML_FILE = "https://raw.githubusercontent.com/REG-Linux/website/refs/heads/main/wiki/mkdocs.yml"

    def extract_bios(self) -> list[BIOSFile]:
        soup = self.get_soup_from_url(self.URLS[0])


class RetroBatExtractor(Extractor):
    FULL_SOURCE = "RetroBat Wiki"
    SIMPLE_SOURCE = "retrobat"
    URLS = (
        "https://raw.githubusercontent.com/RetroBat-Official/retrobat-wiki/refs/heads/master/"
        + "lang/en/systems-and-emulators/supported-game-systems/README.md",
    )

    def extract_bios(self) -> list[BIOSFile]:
        soup = self.get_soup_from_url(self.URLS[0])


class RetroDECKExtractor(Extractor):
    FULL_SOURCE = "RetroDECK Components Repo"
    SIMPLE_SOURCE = "retrodeck"
    URLS = ("https://github.com/RetroDECK/Components",)

    DIRECTORIES_TO_SKIP = (
        ".github/workflows",
        "archive_later",
        "archive_old",
        "automation-tools",
    )

    @classmethod
    def recurse_json_for_bios(cls, d: Union[dict, list, str]) -> list[dict[str, Union[str, list[str]]]]:
        bios: list[dict[str, Union[str, list[str]]]] = []
        if isinstance(d, list):
            for i in d:
                bios.extend(cls.recurse_json_for_bios(i))
        elif isinstance(d, dict):
            for k, v in d.items():
                if k == "bios":
                    if isinstance(v, dict):
                        bios.append(v)
                    else:
                        bios.extend(v)
                else:
                    bios.extend(cls.recurse_json_for_bios(v))
        return bios

    def extract_bios(self) -> list[BIOSFile]:
        soup = self.get_soup_from_url(self.URLS[0])
        contents = soup.find_all("td", {"class": "react-directory-row-name-cell-large-screen"})
        directories: list[str] = []
        for c in contents:
            if c.find("svg", {"class": "icon-directory"}):
                link = c.find("a", {"class": "Link--primary"}, href=True)
                if link.text.strip() in self.DIRECTORIES_TO_SKIP:
                    continue
                directories.append(urljoin(self.GITHUB_URL, str(link["href"])))
        files: list[str] = []
        for d in directories:
            soup = self.get_soup_from_url(d)
            link = soup.find("a", {"title": "component_manifest.json"}, href=True)
            if link:
                files.append(urljoin(self.GITHUB_URL, str(link["href"])))

        bios: list[BIOSFile] = []
        for file in files:
            data = json.loads(self.get_text_from_url(self.create_raw_file_github_link(file)))
            bios_dicts = self.recurse_json_for_bios(data)

            for b in bios_dicts:
                additional_fields: dict[str, set[str]] = {
                    self.create_additional_fields_key("emulator"): set([Path(urlsplit(file).path).stem]),
                }

                filename = sha1 = crc = size = None
                for k, v in b.items():
                    if k == "md5":
                        continue
                    elif k == "filename":
                        if not isinstance(v, str):
                            break

                        filename = v
                    elif k in ("sha1", "crc", "size"):
                        if not isinstance(v, (str, int)):
                            continue

                        v = str(v).lower()
                        if k == "sha1" and re.match(self.SHA1_HASH_REGEX, v):
                            sha1 = v
                        elif k == "crc" and re.match(self.CRC_HASH_REGEX, v):
                            crc = v
                        elif k == "size" and re.match(self.SIZE_REGEX, v):
                            size = v
                    elif isinstance(v, list):
                        additional_fields[self.create_additional_fields_key(k)] = set(v)
                    else:
                        additional_fields[self.create_additional_fields_key(k)] = set([v])

                if filename is None:
                    continue
                md5s = b.get("md5", [None])
                if not isinstance(md5s, list):
                    md5s = [md5s]
                for md5 in md5s:
                    if isinstance(md5, str):
                        md5 = md5.lower()
                        if not re.match(self.MD5_HASH_REGEX, md5):
                            continue
                    if md5 is None and sha1 is None and crc is None:
                        continue

                    bios.append(
                        BIOSFile(
                            sources=set([self.FULL_SOURCE]),
                            filename=filename,
                            md5=md5,
                            sha1=sha1,
                            crc=crc,
                            size=size,
                            additional_fields=additional_fields,
                        )
                    )
        return bios


class RetroPieExtractor(Extractor):
    FULL_SOURCE = "RetroPie Docs"
    SIMPLE_SOURCE = "retropie"
    URLS = ("https://github.com/RetroPie/RetroPie-Docs/tree/master/docs",)

    YAML_FILE = "https://raw.githubusercontent.com/RetroPie/RetroPie-Docs/refs/heads/master/mkdocs.yml"
    MARKDOWN_TABLE_HEADER_REGEX = re.compile(r"^\s*\|([^\|]+\|){2,}\s*$")
    MD5_HEADER_REGEX = re.compile(r"[^a-zA-Z]md5[^a-zA-Z]")

    def extract_bios(self) -> list[BIOSFile]:
        yaml = self.get_text_from_url(self.YAML_FILE)
        emulators: list[str] = []

        bios: list[BIOSFile] = []
        for emulator in emulators:
            md = self.get_text_from_url(self.create_raw_file_github_link(self.URLS[0] + "/" + emulator))

            # bios.append(
            #     BIOSFile(
            #         sources=set([self.FULL_SOURCE]),
            #         filename=filename,
            #         md5=md5,
            #         additional_fields=additional_fields,
            #     )
            # )
        return bios


def main():
    extractors = (
        LibretroSystemExtractor(),
        LibretroMAMEBIOSExtractor(),
        RedumpExtractor(),
        PleasuredomeExtractor(),
        # RetroBatExtractor(),
        # RetroPieExtractor(),
        # REGLinuxExtractor(),
        RetroDECKExtractor(),
    )

    combined_bios_sets: defaultdict[str, list[BIOSFile]] = defaultdict(list)
    for extractor in extractors:
        bios_set = extractor.extract_bios()
        for bios in bios_set:
            current_set = combined_bios_sets[bios.filename.lower()]
            for b in current_set:
                if b.filename != bios.filename:
                    continue
                if b.md5 is not None and bios.md5 is not None and b.md5 != bios.md5:
                    continue
                if b.sha1 is not None and bios.sha1 is not None and b.sha1 != bios.sha1:
                    continue
                if b.crc is not None and bios.crc is not None and b.crc != bios.crc:
                    continue
                if b.size is not None and bios.size is not None and b.size != bios.size:
                    continue

                b.sources = b.sources.union(bios.sources)
                b.md5 = b.md5 or bios.md5
                b.sha1 = b.sha1 or bios.sha1
                b.crc = b.crc or bios.crc
                b.size = b.size or bios.size
                for k, v in bios.additional_fields.items():
                    if k in b.additional_fields:
                        b.additional_fields[k].union(v)
                    else:
                        b.additional_fields[k] = v
                break
            else:
                current_set.append(bios)

    used_filenames = set()
    root = create_starter_xml_tree()
    game = SubElement(root, "game")
    game.set("name", "BIOS Collection")
    for filename in sorted(combined_bios_sets.keys()):
        bios_set = combined_bios_sets[filename]
        for i, bios in enumerate(bios_set):
            filename = bios.filename
            if i > 0:
                filename = str(Path(f"_{i}") / filename)

            assert filename not in used_filenames
            used_filenames.add(filename)

            rom = SubElement(game, "rom")
            rom.set("name", filename)
            if bios.md5 is not None:
                rom.set("md5", bios.md5)
            if bios.sha1 is not None:
                rom.set("sha1", bios.sha1)
            if bios.crc is not None:
                rom.set("crc", bios.crc)
            if bios.size is not None:
                rom.set("size", bios.size)
            if len(bios.sources) == 1:
                rom.set("source", list(bios.sources)[0])
            else:
                for s in sorted(list(bios.sources)):
                    source = SubElement(rom, "source")
                    source.text = s
            for field in sorted(bios.additional_fields.keys()):
                value = list(bios.additional_fields[field])
                if len(value) == 1:
                    rom.set(field, value[0])
                else:
                    for v in sorted(value):
                        element = SubElement(rom, field)
                        element.text = v

    with open(OUTPUT_FILE, "wb") as f:
        ElementTree(root).write(
            f,
            encoding="utf-8",
            xml_declaration=True,
            doctype='<!DOCTYPE datafile PUBLIC "-//Logiqx//DTD ROM Management Datafile//EN" "http://www.logiqx.com/Dats/datafile.dtd">',
            pretty_print=True,
        )


if __name__ == "__main__":
    main()
