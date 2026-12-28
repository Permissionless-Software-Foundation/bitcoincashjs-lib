/* global describe, it, beforeEach */

var assert = require('assert')
var Block = require('../src/block')
var bcrypto = require('../src/crypto')
var Buffer = require('safe-buffer').Buffer

var fixtures = require('./fixtures/block')

// Build a fake transaction exposing a fixed hash, for merkle-tree tests.
function fakeTx (hash) {
  return {
    getHash: function () {
      return Buffer.from(hash, 'hex')
    }
  }
}

// Reference (unguarded) merkle root, used to build the forged trees.
function referenceMerkleRoot (hashes) {
  var level = hashes.map(function (x) {
    return Buffer.isBuffer(x) ? x : Buffer.from(x, 'hex')
  })
  while (level.length > 1) {
    var next = []
    for (var i = 0; i < level.length; i += 2) {
      var left = level[i]
      var right = i + 1 === level.length ? left : level[i + 1]
      next.push(bcrypto.hash256(Buffer.concat([left, right])))
    }
    level = next
  }
  return level[0]
}

function blockWithRoot (txes, merkleRoot) {
  var block = new Block()
  block.transactions = txes
  block.merkleRoot = merkleRoot
  return block
}

describe('Block', function () {
  describe('version', function () {
    it('should be interpreted as an int32le', function () {
      var blockHex = 'ffffffff0000000000000000000000000000000000000000000000000000000000000000414141414141414141414141414141414141414141414141414141414141414101000000020000000300000000'
      var block = Block.fromHex(blockHex)
      assert.equal(-1, block.version)
      assert.equal(1, block.timestamp)
    })
  })

  describe('calculateTarget', function () {
    fixtures.targets.forEach(function (f) {
      it('returns ' + f.expected + ' for 0x' + f.bits, function () {
        var bits = parseInt(f.bits, 16)

        assert.equal(Block.calculateTarget(bits).toString('hex'), f.expected)
      })
    })
  })

  describe('fromBuffer/fromHex', function () {
    fixtures.valid.forEach(function (f) {
      it('imports ' + f.description, function () {
        var block = Block.fromHex(f.hex)

        assert.strictEqual(block.version, f.version)
        assert.strictEqual(block.prevHash.toString('hex'), f.prevHash)
        assert.strictEqual(block.merkleRoot.toString('hex'), f.merkleRoot)
        assert.strictEqual(block.timestamp, f.timestamp)
        assert.strictEqual(block.bits, f.bits)
        assert.strictEqual(block.nonce, f.nonce)
        assert.strictEqual(!block.transactions, f.hex.length === 160)
      })
    })

    fixtures.invalid.forEach(function (f) {
      it('throws on ' + f.exception, function () {
        assert.throws(function () {
          Block.fromHex(f.hex)
        }, new RegExp(f.exception))
      })
    })
  })

  describe('toBuffer/toHex', function () {
    fixtures.valid.forEach(function (f) {
      var block

      beforeEach(function () {
        block = Block.fromHex(f.hex)
      })

      it('exports ' + f.description, function () {
        assert.strictEqual(block.toHex(true), f.hex.slice(0, 160))
        assert.strictEqual(block.toHex(), f.hex)
      })
    })
  })

  describe('getHash/getId', function () {
    fixtures.valid.forEach(function (f) {
      var block

      beforeEach(function () {
        block = Block.fromHex(f.hex)
      })

      it('returns ' + f.id + ' for ' + f.description, function () {
        assert.strictEqual(block.getHash().toString('hex'), f.hash)
        assert.strictEqual(block.getId(), f.id)
      })
    })
  })

  describe('getUTCDate', function () {
    fixtures.valid.forEach(function (f) {
      var block

      beforeEach(function () {
        block = Block.fromHex(f.hex)
      })

      it('returns UTC date of ' + f.id, function () {
        var utcDate = block.getUTCDate().getTime()

        assert.strictEqual(utcDate, f.timestamp * 1e3)
      })
    })
  })

  describe('calculateMerkleRoot', function () {
    it('should throw on zero-length transaction array', function () {
      assert.throws(function () {
        Block.calculateMerkleRoot([])
      }, /Cannot compute merkle root for zero transactions/)
    })

    fixtures.valid.forEach(function (f) {
      if (f.hex.length === 160) return

      var block

      beforeEach(function () {
        block = Block.fromHex(f.hex)
      })

      it('returns ' + f.merkleRoot + ' for ' + f.id, function () {
        assert.strictEqual(Block.calculateMerkleRoot(block.transactions).toString('hex'), f.merkleRoot)
      })
    })
  })

  describe('checkMerkleRoot', function () {
    fixtures.valid.forEach(function (f) {
      if (f.hex.length === 160) return

      var block

      beforeEach(function () {
        block = Block.fromHex(f.hex)
      })

      it('returns ' + f.valid + ' for ' + f.id, function () {
        assert.strictEqual(block.checkMerkleRoot(), true)
      })
    })
  })

  describe('checkProofOfWork', function () {
    fixtures.valid.forEach(function (f) {
      var block

      beforeEach(function () {
        block = Block.fromHex(f.hex)
      })

      it('returns ' + f.valid + ' for ' + f.id, function () {
        assert.strictEqual(block.checkProofOfWork(), f.valid)
      })
    })
  })

  describe('merkle tree mutation detection (CVE-2026-107846)', function () {
    var h = [
      '0000000000000000000000000000000000000000000000000000000000000001',
      '0000000000000000000000000000000000000000000000000000000000000002',
      '0000000000000000000000000000000000000000000000000000000000000003',
      '0000000000000000000000000000000000000000000000000000000000000004'
    ]

    describe('honest trees', function () {
      it('accepts a single-transaction (odd count) tree', function () {
        var txes = [fakeTx(h[0])]
        var root = referenceMerkleRoot([h[0]])

        assert.strictEqual(Block.calculateMerkleRoot(txes).toString('hex'), root.toString('hex'))
        assert.strictEqual(blockWithRoot(txes, root).checkMerkleRoot(), true)
      })

      it('accepts an odd-count (3 tx) tree, padding the last node', function () {
        var txes = [fakeTx(h[0]), fakeTx(h[1]), fakeTx(h[2])]
        var root = referenceMerkleRoot([h[0], h[1], h[2]])
        var mutated = { value: true }

        assert.strictEqual(Block.calculateMerkleRoot(txes, mutated).toString('hex'), root.toString('hex'))
        assert.strictEqual(mutated.value, false, 'odd-node padding must not be treated as a mutation')
        assert.strictEqual(blockWithRoot(txes, root).checkMerkleRoot(), true)
      })

      it('accepts an even-count (4 tx) tree', function () {
        var txes = [fakeTx(h[0]), fakeTx(h[1]), fakeTx(h[2]), fakeTx(h[3])]
        var root = referenceMerkleRoot([h[0], h[1], h[2], h[3]])
        var mutated = { value: true }

        assert.strictEqual(Block.calculateMerkleRoot(txes, mutated).toString('hex'), root.toString('hex'))
        assert.strictEqual(mutated.value, false)
        assert.strictEqual(blockWithRoot(txes, root).checkMerkleRoot(), true)
      })

      it('still rejects zero transactions', function () {
        assert.throws(function () {
          Block.calculateMerkleRoot([])
        }, /Cannot compute merkle root for zero transactions/)
      })

      it('returns false from checkMerkleRoot when there are no transactions', function () {
        assert.strictEqual(new Block().checkMerkleRoot(), false)
      })
    })

    describe('mutated trees', function () {
      it('throws from calculateMerkleRoot on adjacent duplicates at level 0', function () {
        // Forged list: [A, B, C, C] has the same root as the honest [A, B, C].
        var txes = [fakeTx(h[0]), fakeTx(h[1]), fakeTx(h[2]), fakeTx(h[2])]

        assert.throws(function () {
          Block.calculateMerkleRoot(txes)
        }, TypeError)
      })

      it('throws from calculateMerkleRoot on adjacent duplicates at a higher level', function () {
        // [A, B, A, B]: level 0 has no duplicates, level 1 has two equal nodes.
        var txes = [fakeTx(h[0]), fakeTx(h[1]), fakeTx(h[0]), fakeTx(h[1])]

        assert.throws(function () {
          Block.calculateMerkleRoot(txes)
        }, TypeError)
      })

      it('reports mutated via the out-param instead of throwing', function () {
        var txes = [fakeTx(h[0]), fakeTx(h[1]), fakeTx(h[2]), fakeTx(h[2])]
        var mutated = { value: false }
        var root = Block.calculateMerkleRoot(txes, mutated)

        assert.strictEqual(mutated.value, true)
        assert.strictEqual(root.toString('hex'), referenceMerkleRoot([h[0], h[1], h[2], h[2]]).toString('hex'))
      })

      it('returns false from checkMerkleRoot for a forged 4-tx list with the honest 3-tx root', function () {
        var honestTxes = [fakeTx(h[0]), fakeTx(h[1]), fakeTx(h[2])]
        var honestRoot = referenceMerkleRoot([h[0], h[1], h[2]])
        var forgedTxes = [fakeTx(h[0]), fakeTx(h[1]), fakeTx(h[2]), fakeTx(h[2])]

        // Sanity check: the unguarded algorithm yields the same root.
        assert.strictEqual(
          referenceMerkleRoot([h[0], h[1], h[2], h[2]]).toString('hex'),
          honestRoot.toString('hex')
        )

        assert.strictEqual(blockWithRoot(honestTxes, honestRoot).checkMerkleRoot(), true)
        assert.strictEqual(blockWithRoot(forgedTxes, honestRoot).checkMerkleRoot(), false)
      })

      it('returns false from checkMerkleRoot for duplicates at a higher level', function () {
        var root = referenceMerkleRoot([h[0], h[1], h[0], h[1]])
        var txes = [fakeTx(h[0]), fakeTx(h[1]), fakeTx(h[0]), fakeTx(h[1])]

        assert.strictEqual(blockWithRoot(txes, root).checkMerkleRoot(), false)
      })

      it('rejects a real fixture block when a transaction list is padded', function () {
        // Find a real block with an odd transaction count (> 1): duplicating its
        // last transaction preserves the merkle root, which is exactly the
        // forged-block scenario from CVE-2026-107846.
        var block
        fixtures.valid.forEach(function (f) {
          if (block || f.hex.length === 160) return
          var candidate = Block.fromHex(f.hex)
          if (candidate.transactions.length > 1 && candidate.transactions.length % 2 === 1) {
            block = candidate
          }
        })

        assert.ok(block, 'expected an odd-count (>1) block fixture')

        var padded = new Block()
        padded.merkleRoot = block.merkleRoot
        padded.transactions = block.transactions.concat([
          block.transactions[block.transactions.length - 1]
        ])

        assert.strictEqual(block.checkMerkleRoot(), true)
        assert.strictEqual(padded.checkMerkleRoot(), false)
      })
    })
  })
})
