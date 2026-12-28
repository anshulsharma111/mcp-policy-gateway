from gateway.policy.sql_guard import validate_sql


def test_parameterized_select_allowed():
    result = validate_sql("SELECT id, status FROM invoices WHERE id = ?", [9])
    assert result.allowed
    assert result.rule_id == "SQL-ALLOW"


def test_plain_select_allowed():
    assert validate_sql("SELECT id, status FROM invoices WHERE id = 9").allowed


def test_stacked_query_blocked():
    result = validate_sql("SELECT * FROM invoices; DROP TABLE invoices")
    assert not result.allowed
    assert result.rule_id in {"SQL-STACKED", "SQL-FORBIDDEN-KEYWORD"}


def test_dml_blocked():
    for sql in (
        "INSERT INTO invoices VALUES (1)",
        "UPDATE invoices SET amount=0",
        "DELETE FROM invoices",
        "DROP TABLE invoices",
        "ALTER TABLE invoices ADD COLUMN x INT",
    ):
        assert not validate_sql(sql).allowed, sql


def test_pragma_and_attach_blocked():
    assert not validate_sql("PRAGMA table_info(invoices)").allowed
    assert not validate_sql("ATTACH DATABASE 'file.db' AS other").allowed


def test_comment_bypass_blocked():
    result = validate_sql("SELECT * FROM invoices -- \n; DELETE FROM invoices")
    assert not result.allowed
    assert result.rule_id == "SQL-COMMENT-BYPASS"


def test_tautology_blocked():
    assert not validate_sql("SELECT * FROM invoices WHERE id = 1 OR 1=1").allowed
    assert not validate_sql("SELECT * FROM invoices WHERE name = 'x' OR 'a'='a'").allowed


def test_params_require_placeholders():
    result = validate_sql("SELECT id FROM invoices WHERE id = 9", [9])
    assert not result.allowed
    assert result.rule_id == "SQL-PARAMS-UNUSED"
