-- Handwritten subset of the BinDiff v8 result schema with synthetic addresses.
CREATE TABLE function (
    id INTEGER PRIMARY KEY,
    address1 BIGINT,
    address2 BIGINT,
    similarity DOUBLE PRECISION
);

INSERT INTO function (address1, address2, similarity) VALUES
    (0x100030, 0x400050, 0.95),
    (0x100010, 0x400020, 0.5);
