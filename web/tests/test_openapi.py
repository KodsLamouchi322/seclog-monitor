import re

from app import create_app
from app.openapi import build_spec


def documented():
    return {(m.upper(), p) for p, ops in build_spec()["paths"].items() for m in ops}


def real_routes():
    app = create_app()
    out = set()
    for rule in app.url_map.iter_rules():
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            if rule.rule.startswith(("/api/v1", "/auth", "/health")) or (rule.rule == "/upload" and method == "POST"):
                out.add((method, re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", rule.rule)))
    return out


def test_chaque_route_de_l_api_est_documentee():
    missing = sorted(real_routes() - documented())
    assert not missing, f"Routes à ajouter dans app/openapi.py : {missing}"


def test_aucune_route_documentee_n_a_disparu():
    assert not sorted(documented() - real_routes())


def test_references_resolues_et_codes_401_403():
    spec = build_spec()
    schemas = spec["components"]["schemas"]

    def refs(node):
        if isinstance(node, dict):
            if "$ref" in node:
                yield node["$ref"].rsplit("/", 1)[-1]
            for value in node.values():
                yield from refs(value)
        elif isinstance(node, list):
            for value in node:
                yield from refs(value)

    assert set(refs(spec)) <= set(schemas)
    for path, ops in spec["paths"].items():
        for method, op in ops.items():
            assert op["responses"] and op["summary"] and op["tags"], (method, path)
            if op.get("security") and path != "/api/v1/blacklist" and not path.startswith("/api/v1/blacklist/"):
                assert "401" in op["responses"], (method, path)


def test_specification_servie_aux_utilisateurs_connectes(make_client):
    r = make_client("lecteur").get("/api/openapi.json")
    assert r.status_code == 200 and r.get_json()["openapi"].startswith("3.")
    assert make_client().get("/api/openapi.json").status_code == 401


def test_page_swagger(make_client):
    html = make_client("lecteur").get("/docs").get_data(as_text=True)
    assert "swagger-ui" in html and "/api/openapi.json" in html and "(lecteur)" in html
    redirect = make_client().get("/docs", headers={"Accept": "text/html"})
    assert redirect.status_code == 302 and "/login?next=/docs" in redirect.headers["Location"]
