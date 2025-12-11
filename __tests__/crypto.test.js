const {
  generateHash,
  generatePasswordHash,
  verifyPassword,
} = require("../src/crypto.js");

const { createHash, pbkdf2Sync } = require("crypto");

jest.mock("crypto", () => ({
  createHash: jest.fn(),
  pbkdf2Sync: jest.fn(),
}));

describe("generateHash", () => {
  test("повертає hex-хеш", () => {
    const mockDigest = jest.fn().mockReturnValue("abc123");
    const mockUpdate = jest.fn(() => ({ digest: mockDigest }));

    createHash.mockReturnValue({ update: mockUpdate });

    const result = generateHash("Hello");

    expect(createHash).toHaveBeenCalledWith("sha256");
    expect(mockUpdate).toHaveBeenCalledWith("Hello");
    expect(result).toBe("abc123");
  });
});

describe("generatePasswordHash", () => {
  test("викликає pbkdf2Sync з правильними параметрами", () => {
    pbkdf2Sync.mockReturnValue(Buffer.from("1234abcd", "hex"));

    const result = generatePasswordHash("pass", "salt");

    expect(pbkdf2Sync).toHaveBeenCalledWith(
      "pass",
      "salt",
      10000,
      64,
      "sha512"
    );

    expect(result).toBe("1234abcd");
  });
});

describe("verifyPassword", () => {
  test("повертає true коли паролі збігаються", () => {
    pbkdf2Sync.mockReturnValue(Buffer.from("deadbeef", "hex"));

    const storedHash = "deadbeef";
    const isValid = verifyPassword("123456", storedHash, "salt");

    expect(isValid).toBe(true);
  });

  test("повертає false коли не співпадає", () => {
    pbkdf2Sync.mockReturnValue(Buffer.from("aaaa", "hex"));

    const storedHash = "bbbb";
    const isValid = verifyPassword("123456", storedHash, "salt");

    expect(isValid).toBe(false);
  });
});
