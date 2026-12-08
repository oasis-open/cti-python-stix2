from collections import OrderedDict
import io

import pytest

import stix2
from stix2 import DEFAULT_VERSION, exceptions, parsing, registration, registry

BUNDLE = {
    "type": "bundle",
    "id": "bundle--00000000-0000-4000-8000-000000000007",
    "objects": [
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--00000000-0000-4000-8000-000000000001",
            "created": "2017-01-01T12:34:56.000Z",
            "modified": "2017-01-01T12:34:56.000Z",
            "pattern": "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']",
            "pattern_type": "stix",
            "valid_from": "2017-01-01T12:34:56Z",
            "indicator_types": [
                "malicious-activity",
            ],
        },
        {
            "type": "malware",
            "spec_version": "2.1",
            "id": "malware--00000000-0000-4000-8000-000000000003",
            "created": "2017-01-01T12:34:56.000Z",
            "modified": "2017-01-01T12:34:56.000Z",
            "name": "Cryptolocker",
            "malware_types": [
                "ransomware",
            ],
            "is_family": False,
        },
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": "relationship--00000000-0000-4000-8000-000000000005",
            "created": "2017-01-01T12:34:56.000Z",
            "modified": "2017-01-01T12:34:56.000Z",
            "relationship_type": "indicates",
            "source_ref": "indicator--a740531e-63ff-4e49-a9e1-a0a3eed0e3e7",
            "target_ref": "malware--9c4638ec-f1de-4ddb-abf4-1b760417654e",
        },
    ],
}


def test_dict_to_stix2_bundle_with_version():
    with pytest.raises(exceptions.InvalidValueError) as excinfo:
        parsing.dict_to_stix2(BUNDLE, version='2.0')

    msg = "Invalid value for Bundle 'objects': Spec version 2.0 bundles don't yet support containing objects of a different spec version."
    assert str(excinfo.value) == msg


def test_parse_observable_with_version():
    observable = {"type": "file", "name": "foo.exe"}
    obs_obj = parsing.parse_observable(observable, version='2.1')
    v = 'v21'

    assert v in str(obs_obj.__class__)


@pytest.mark.xfail(reason="The default version is not 2.1", condition=DEFAULT_VERSION != "2.1")
def test_parse_observable_with_no_version():
    observable = {"type": "file", "name": "foo.exe", "spec_version": "2.1"}
    obs_obj = parsing.parse_observable(observable)
    v = 'v21'

    assert v in str(obs_obj.__class__)


def test_register_marking_with_version():
    class NewMarking1:
        _type = 'x-new-marking1'
        _properties = OrderedDict()

    registration._register_marking(NewMarking1, version='2.1')

    assert NewMarking1._type in registry.STIX2_OBJ_MAPS['2.1']['markings']
    assert 'v21' in str(registry.STIX2_OBJ_MAPS['2.1']['markings'][NewMarking1._type])


@pytest.mark.xfail(reason="The default version is not 2.1", condition=DEFAULT_VERSION != "2.1")
def test_register_marking_with_no_version():
    # Uses default version (2.1 in this case)
    class NewMarking2:
        _type = 'x-new-marking2'
        _properties = OrderedDict()

    registration._register_marking(NewMarking2)

    assert NewMarking2._type in registry.STIX2_OBJ_MAPS['2.1']['markings']
    assert 'v21' in str(registry.STIX2_OBJ_MAPS['2.1']['markings'][NewMarking2._type])


@pytest.mark.parametrize(
    "data", [
        "",
        "x",
        "null",
        "42",
        "[]",
        '"str"',
        '["type"]',
        '"a type"',
        b"\xff",
    ],
)
def test_parse_text_not_json_object_raises_invalid_json_error(data):
    with pytest.raises(exceptions.InvalidJSONError) as excinfo:
        stix2.parse(data)

    assert isinstance(excinfo.value, exceptions.ParseError)
    assert isinstance(excinfo.value, exceptions.STIXError)
    assert isinstance(excinfo.value, ValueError)


@pytest.mark.parametrize("data", ["x", "[]"])
def test_parse_file_not_json_object_raises_invalid_json_error(data):
    with pytest.raises(exceptions.InvalidJSONError) as excinfo:
        stix2.parse(io.StringIO(data))

    assert isinstance(excinfo.value, exceptions.STIXError)
    assert isinstance(excinfo.value, ValueError)


TEXT_NOT_JSON_OBJECT = ["", "x", "null", "42", "[]", '"str"', '["type"]', '"a type"']


@pytest.mark.parametrize("data", TEXT_NOT_JSON_OBJECT + [b"\xff"])
def test_parse_observable_text_not_json_object_raises_invalid_json_error(data):
    with pytest.raises(exceptions.InvalidJSONError) as excinfo:
        stix2.parse_observable(data)

    assert isinstance(excinfo.value, exceptions.ParseError)
    assert isinstance(excinfo.value, exceptions.STIXError)
    assert isinstance(excinfo.value, ValueError)


@pytest.mark.parametrize("data", TEXT_NOT_JSON_OBJECT)
def test_parse_observable_file_not_json_object_raises_invalid_json_error(data):
    with pytest.raises(exceptions.InvalidJSONError) as excinfo:
        stix2.parse_observable(io.StringIO(data))

    assert isinstance(excinfo.value, exceptions.STIXError)
    assert isinstance(excinfo.value, ValueError)


@pytest.mark.parametrize("data", [1, None])
def test_parse_observable_wrong_argument_type_still_raises_value_error(data):
    with pytest.raises(ValueError) as excinfo:
        stix2.parse_observable(data)

    assert not isinstance(excinfo.value, exceptions.STIXError)
    assert str(excinfo.value) == "Cannot convert '%s' to dictionary." % data


@pytest.mark.parametrize("data", [1, None])
def test_parse_wrong_argument_type_still_raises_value_error(data):
    with pytest.raises(ValueError) as excinfo:
        stix2.parse(data)

    assert not isinstance(excinfo.value, exceptions.STIXError)
    assert str(excinfo.value) == "Cannot convert '%s' to dictionary." % data


@pytest.mark.parametrize("obj_type", [["indicator"], {"indicator": 1}])
@pytest.mark.parametrize("version", [None, "2.0", "2.1"])
@pytest.mark.parametrize("allow_custom", [False, True])
def test_parse_unhashable_type_raises_parse_error(obj_type, version, allow_custom):
    with pytest.raises(exceptions.ParseError):
        stix2.parse(
            {
                "type": obj_type,
                "spec_version": "2.1",
                "id": "indicator--00000000-0000-4000-8000-000000000001",
            },
            allow_custom=allow_custom,
            version=version,
        )


@pytest.mark.parametrize("obj_type", [["file"], {"file": 1}])
@pytest.mark.parametrize("version", [None, "2.0", "2.1"])
@pytest.mark.parametrize("allow_custom", [False, True])
def test_parse_observable_unhashable_type_raises_parse_error(obj_type, version, allow_custom):
    with pytest.raises(exceptions.ParseError):
        stix2.parse_observable(
            {"type": obj_type, "name": "foo.exe"},
            allow_custom=allow_custom,
            version=version,
        )


@pytest.mark.parametrize("spec_version", [["2.1"], {}])
@pytest.mark.parametrize("allow_custom", [False, True])
def test_parse_unhashable_spec_version_raises_parse_error(spec_version, allow_custom):
    with pytest.raises(exceptions.ParseError):
        stix2.parse(
            {
                "type": "indicator",
                "spec_version": spec_version,
                "id": "indicator--00000000-0000-4000-8000-000000000001",
            },
            allow_custom=allow_custom,
        )


@pytest.mark.parametrize(
    "objects", [
        None,
        "x",
        1,
        {},
        {"type": "indicator"},
        [1],
        [None],
        ["x"],
        [{}],
        [{"type": ["indicator"], "id": "indicator--00000000-0000-4000-8000-000000000001"}],
        [{"type": "indicator", "spec_version": 1, "id": "indicator--00000000-0000-4000-8000-000000000001"}],
    ],
)
@pytest.mark.parametrize("allow_custom", [False, True])
def test_parse_bundle_with_invalid_objects_raises_parse_error(objects, allow_custom):
    with pytest.raises(exceptions.ParseError):
        stix2.parse(
            {
                "type": "bundle",
                "id": "bundle--00000000-0000-4000-8000-000000000007",
                "objects": objects,
            },
            allow_custom=allow_custom,
        )


@pytest.mark.parametrize("bundle_objects", [{}, {"objects": []}])
def test_parse_bundle_without_objects_is_spec_version_2_1(bundle_objects):
    bundle = stix2.parse({
        "type": "bundle",
        "id": "bundle--00000000-0000-4000-8000-000000000007",
        **bundle_objects,
    })

    assert isinstance(bundle, stix2.v21.Bundle)


@pytest.mark.parametrize(
    "extensions", [
        1,
        "x",
        ["x"],
        {"x": 1},
        {"extension-definition--d83fce45-ef58-4c6c-a3f4-1fbc32e98c6e": None},
        {"extension-definition--d83fce45-ef58-4c6c-a3f4-1fbc32e98c6e": "x"},
    ],
)
@pytest.mark.parametrize("allow_custom", [False, True])
def test_parse_invalid_extensions_raises_invalid_value_error(extensions, allow_custom):
    with pytest.raises(exceptions.InvalidValueError) as excinfo:
        stix2.parse({**BUNDLE["objects"][0], "extensions": extensions}, allow_custom=allow_custom)

    assert excinfo.value.prop_name == "extensions"


@pytest.mark.parametrize(
    "extensions", [
        1,
        "x",
        ["x"],
        {"extension-definition--d83fce45-ef58-4c6c-a3f4-1fbc32e98c6e": None},
        {"extension-definition--d83fce45-ef58-4c6c-a3f4-1fbc32e98c6e": {"extension_type": 5}},
    ],
)
def test_parse_unknown_type_with_invalid_extensions_raises_parse_error(extensions):
    with pytest.raises(exceptions.ParseError):
        stix2.parse({
            "type": "x-unregistered-type",
            "spec_version": "2.1",
            "id": "x-unregistered-type--00000000-0000-4000-8000-000000000001",
            "extensions": extensions,
        })
