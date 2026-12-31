/*global process*/
const Buffer = require('buffer').Buffer;
const fs = require('fs');
const test = require('tape');
const jws = require('..');

function readfile(path) {
  return fs.readFileSync(__dirname + '/' + path).toString();
}

function readstream(path) {
  return fs.createReadStream(__dirname + '/' + path);
}

const rsaPrivateKey = readfile('rsa-private.pem');
const rsaPublicKey = readfile('rsa-public.pem');
const rsaWrongPublicKey = readfile('rsa-wrong-public.pem');
const ecdsaPrivateKey = {
  '256': readfile('ec256-private.pem'),
  '384': readfile('ec384-private.pem'),
  '512': readfile('ec512-private.pem'),
};
const ecdsaPublicKey = {
  '256': readfile('ec256-public.pem'),
  '384': readfile('ec384-public.pem'),
  '512': readfile('ec512-public.pem'),
};
const ecdsaWrongPublicKey = {
  '256': readfile('ec256-wrong-public.pem'),
  '384': readfile('ec384-wrong-public.pem'),
  '512': readfile('ec512-wrong-public.pem'),
};

const BITS = ['256', '384', '512'];
const CURVES = {
  '256': '256',
  '384': '384',
  '512': '521',
};

BITS.forEach(function (bits) {
  test('HMAC using SHA-'+bits+' hash algorithm', function (t) {
    const alg = 'HS'+bits;
    const header = { alg: alg, typ: 'JWT' };
    const payload = {name: 'oh hey', value: ['one', 2, 3]};
    const secret = 'sup';
    const jwsObj = jws.sign({
      header: header,
      payload: payload,
      secret: secret
    });
    const parts = jws.decode(jwsObj);
    t.ok(jws.verify(jwsObj, alg, secret), 'should verify');
    t.notOk(jws.verify(jwsObj, alg, 'something else'), 'should not verify with non-matching secret');
    t.same(parts.payload, payload, 'should match payload');
    t.same(parts.header, header, 'should match header');
    t.end();
  });
});

BITS.forEach(function (bits) {
  test('RSASSA using SHA-'+bits+' hash algorithm', function (t) {
    const alg = 'RS'+bits;
    const header = { alg: alg };
    const payload = {name: 'oh hey', value: ['one', 2, 3]};
    const privateKey = rsaPrivateKey;
    const publicKey = rsaPublicKey;
    const wrongPublicKey = rsaWrongPublicKey;
    const jwsObj = jws.sign({
      header: header,
      payload: payload,
      privateKey: privateKey
    });
    const parts = jws.decode(jwsObj, { json: true });
    t.ok(jws.verify(jwsObj, alg, publicKey), 'should verify');
    t.notOk(jws.verify(jwsObj, alg, wrongPublicKey), 'should not verify with non-matching public key');
    t.notOk(jws.verify(jwsObj, 'HS'+bits, publicKey), 'should not verify with non-matching algorithm');
    t.same(parts.payload, payload, 'should match payload');
    t.same(parts.header, header, 'should match header');
    t.end();
  });
});

BITS.forEach(function (bits) {
  const curve = CURVES[bits];
  test('ECDSA using P-'+curve+' curve and SHA-'+bits+' hash algorithm', function (t) {
    const alg = 'ES'+bits;
    const header = { alg: alg };
    const payload = 'oh hey';
    const privateKey = ecdsaPrivateKey['256'];
    const publicKey = ecdsaPublicKey['256'];
    const wrongPublicKey = ecdsaWrongPublicKey['256'];
    const jwsObj = jws.sign({
      header: header,
      payload: payload,
      privateKey: privateKey
    });
    const parts = jws.decode(jwsObj);
    t.ok(jws.verify(jwsObj, alg, publicKey), 'should verify');
    t.notOk(jws.verify(jwsObj, alg, wrongPublicKey), 'should not verify with non-matching public key');
    t.notOk(jws.verify(jwsObj, 'HS'+bits, publicKey), 'should not verify with non-matching algorithm');
    t.same(parts.payload, payload, 'should match payload');
    t.same(parts.header, header, 'should match header');
    t.end();
  });
});

test('No digital signature or MAC value included', function (t) {
  const alg = 'none';
  const header = { alg: alg };
  const payload = 'oh hey';
  const jwsObj = jws.sign({
    header: header,
    payload: payload,
  });
  const parts = jws.decode(jwsObj);
  t.ok(jws.verify(jwsObj, alg), 'should verify');
  t.ok(jws.verify(jwsObj, alg, 'anything'), 'should still verify');
  t.notOk(jws.verify(jwsObj, 'HS256', 'anything'), 'should not verify with non-matching algorithm');
  t.same(parts.payload, payload, 'should match payload');
  t.same(parts.header, header, 'should match header');
  t.end();
});

test('Streaming sign: HMAC', function (t) {
  const dataStream = readstream('data.txt');
  const secret = 'shhhhh';
  const sig = jws.createSign({
    header: { alg: 'HS256' },
    secret: secret
  });
  dataStream.pipe(sig.payload);
  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, 'HS256', secret), 'should verify');
    t.end();
  });
});

test('Streaming sign: RSA', function (t) {
  const dataStream = readstream('data.txt');
  const privateKeyStream = readstream('rsa-private.pem');
  const publicKey = rsaPublicKey;
  const wrongPublicKey = rsaWrongPublicKey;
  const sig = jws.createSign({
    header: { alg: 'RS256' },
  });
  dataStream.pipe(sig.payload);

  process.nextTick(function () {
    privateKeyStream.pipe(sig.key);
  });

  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, 'RS256', publicKey), 'should verify');
    t.notOk(jws.verify(signature, 'RS256', wrongPublicKey), 'should not verify');
    t.same(jws.decode(signature).payload, readfile('data.txt'), 'got all the data');
    t.end();
  });
});

test('Streaming sign: RSA, predefined streams', function (t) {
  const dataStream = readstream('data.txt');
  const privateKeyStream = readstream('rsa-private.pem');
  const publicKey = rsaPublicKey;
  const wrongPublicKey = rsaWrongPublicKey;
  const sig = jws.createSign({
    header: { alg: 'RS256' },
    payload: dataStream,
    privateKey: privateKeyStream
  });
  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, 'RS256', publicKey), 'should verify');
    t.notOk(jws.verify(signature, 'RS256', wrongPublicKey), 'should not verify');
    t.same(jws.decode(signature).payload, readfile('data.txt'), 'got all the data');
    t.end();
  });
});

test('Streaming verify: ECDSA', function (t) {
  const dataStream = readstream('data.txt');
  const privateKeyStream = readstream('ec512-private.pem');
  const publicKeyStream = readstream('ec512-public.pem');
  const sigStream = jws.createSign({
    header: { alg: 'ES512' },
    payload: dataStream,
    privateKey: privateKeyStream
  });
  const verifier = jws.createVerify({algorithm: 'ES512'});
  sigStream.pipe(verifier.signature);
  publicKeyStream.pipe(verifier.key);
  verifier.on('done', function (valid) {
    t.ok(valid, 'should verify');
    t.end();
  });
});

test('Streaming verify: ECDSA, with invalid key', function (t) {
  const dataStream = readstream('data.txt');
  const privateKeyStream = readstream('ec512-private.pem');
  const publicKeyStream = readstream('ec512-wrong-public.pem');
  const sigStream = jws.createSign({
    header: { alg: 'ES512' },
    payload: dataStream,
    privateKey: privateKeyStream
  });
  const verifier = jws.createVerify({
    algorithm: 'ES512',
    signature: sigStream,
    publicKey: publicKeyStream,
  });
  verifier.on('done', function (valid) {
    t.notOk(valid, 'should not verify');
    t.end();
  });
});

test('jws.decode: not a jws signature', function (t) {
  t.same(jws.decode('some garbage string'), null);
  t.same(jws.decode('http://sub.domain.org'), null);
  t.end();
});

test('jws.decode: with a bogus header ', function (t) {
  const header = Buffer('oh hei').toString('base64');
  const payload = Buffer('sup').toString('base64');
  const sig = header + '.' + payload + '.';
  const parts = jws.decode(sig);
  t.same(parts, null);
  t.end();
});

test('jws.verify: missing or invalid algorithm', function (t) {
  const header = Buffer('{"something":"not an algo"}').toString('base64');
  const payload = Buffer('sup').toString('base64');
  const sig = header + '.' + payload + '.';
  try { jws.verify(sig) }
  catch (e) {
    t.same(e.code, 'MISSING_ALGORITHM');
  }
  try { jws.verify(sig, 'whatever') }
  catch (e) {
    t.ok(e.message.match('"whatever" is not a valid algorithm.'));
  }
  t.end();
});

test('jws.verify: HMAC token forged with the RSA public key', function (t) {
  const forged = jws.sign({
    header: { alg: 'HS256' },
    payload: 'forged',
    secret: rsaPublicKey
  });
  t.notOk(jws.verify(forged, 'RS256', rsaPublicKey), 'should not verify with the expected algorithm');
  var result;
  try { result = jws.verify(forged, rsaPublicKey) }
  catch (e) { result = false }
  t.notOk(result, 'should not use the algorithm from the header');
  t.end();
});

test('jws.verify: unsigned token with "none" algorithm', function (t) {
  const forged = jws.sign({
    header: { alg: 'none' },
    payload: 'forged'
  });
  t.notOk(jws.verify(forged, 'HS256', 'shhhh'), 'should not verify with HMAC secret');
  t.notOk(jws.verify(forged, 'RS256', rsaPublicKey), 'should not verify with RSA public key');
  t.end();
});

test('Streaming verify: HMAC token forged with the RSA public key', function (t) {
  const forged = jws.sign({
    header: { alg: 'HS256' },
    payload: 'forged',
    secret: rsaPublicKey
  });
  const verifier = jws.createVerify({
    algorithm: 'RS256',
    signature: forged,
    publicKey: rsaPublicKey,
  });
  verifier.on('done', function (valid) {
    t.notOk(valid, 'should not verify');
    t.end();
  });
});


test('jws.isValid', function (t) {
  const valid = jws.sign({ header: { alg: 'hs256' }, payload: 'hi', secret: 'shhh' });
  const invalid = (function(){
    const header = Buffer('oh hei').toString('base64');
    const payload = Buffer('sup').toString('base64');
    return header + '.' + payload + '.';
  })();
  t.same(jws.isValid('http://sub.domain.org'), false);
  t.same(jws.isValid(invalid), false);
  t.same(jws.isValid(valid), true);
  t.end();
});

test('Streaming sign: HMAC with empty secret buffer', function (t) {
  const dataStream = readstream('data.txt');
  const secret = Buffer(0);
  const sig = jws.createSign({
    header: { alg: 'HS256' },
    secret: secret
  });
  dataStream.pipe(sig.payload);
  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, 'HS256', secret), 'should verify');
    t.end();
  }).sign();
});

test('Streaming sign: HMAC with empty secret string', function (t) {
  const dataStream = readstream('data.txt');
  const secret = '';
  const sig = jws.createSign({
    header: { alg: 'HS256' },
    secret: secret
  });
  dataStream.pipe(sig.payload);
  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, 'HS256', secret), 'should verify');
    t.end();
  }).sign();
});

test('Streaming sign: HMAC with undefined secret', function (t) {
  try {
    jws.createSign({
      header: { alg: 'HS256' },
      secret: undefined
    });
    t.fail('should have errored');
    t.end();
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
    t.end();
  }
});

test('Streaming sign: HMAC with null secret', function (t) {
  try {
    jws.createSign({
      header: { alg: 'HS256' },
      secret: null
    });
    t.fail('should have errored');
    t.end();
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
    t.end();
  }
});

test('Streaming verify: HMAC with empty secret buffer', function (t) {
  const secret = Buffer(0);
  jws.createVerify({
    signature: 'eyJhbGciOiJIUzI1NiJ9.b25lLCB0d28sIHRocmVlCg.V1oQ0aq6FgAoe7C2TORtYpQAbYzJoFNFZlJkTlF1e60',
    algorithm: 'HS256',
    secret: secret
  }).on('done', function (valid, decoded) {
    t.true(valid);
    t.same(decoded.payload, readfile('data.txt'));
    t.end();
  }).verify();
});

test('Streaming verify: HMAC with empty secret string', function (t) {
  const secret = '';
  jws.createVerify({
    signature: 'eyJhbGciOiJIUzI1NiJ9.b25lLCB0d28sIHRocmVlCg.V1oQ0aq6FgAoe7C2TORtYpQAbYzJoFNFZlJkTlF1e60',
    algorithm: 'HS256',
    secret: secret
  }).on('done', function (valid, decoded) {
    t.true(valid);
    t.same(decoded.payload, readfile('data.txt'));
    t.end();
  }).verify();
});

test('Streaming verify: HMAC with undefined secret', function (t) {
  try {
    jws.createVerify({
      signature: 'eyJhbGciOiJIUzI1NiJ9.b25lLCB0d28sIHRocmVlCg.V1oQ0aq6FgAoe7C2TORtYpQAbYzJoFNFZlJkTlF1e60',
      algorithm: 'HS256',
      secret: undefined
    });
    t.fail('should have errored');
    t.end();
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
    t.end();
  }
});

test('Streaming verify: HMAC with null secret', function (t) {
  try {
    jws.createVerify({
      signature: 'eyJhbGciOiJIUzI1NiJ9.b25lLCB0d28sIHRocmVlCg.V1oQ0aq6FgAoe7C2TORtYpQAbYzJoFNFZlJkTlF1e60',
      algorithm: 'HS256',
      secret: null
    });
    t.fail('should have errored');
    t.end();
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
    t.end();
  }
});

test('Streaming verify: HMAC token forged with an empty secret, secret lookup misses', function (t) {
  const secrets = { 'known': 'shhhh' };
  const forged = jws.sign({
    header: { alg: 'HS256', kid: 'unknown' },
    payload: 'forged',
    secret: Buffer(0)
  });
  const header = jws.decode(forged).header;
  var valid = false;
  try {
    var verifier = jws.createVerify({
      algorithm: 'HS256',
      signature: forged,
      secret: secrets[header.kid]
    });
    verifier.on('done', function (result) {
      valid = result;
    });
    valid = verifier.verify();
    t.fail('should have errored');
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
  }
  t.notOk(valid, 'forged token should not verify');
  t.end();
});

test('Streaming sign: HMAC with the secret written after construction', function (t) {
  const dataStream = readstream('data.txt');
  const secret = 'shhhh';
  const signer = jws.createSign({
    header: { alg: 'HS256' }
  });
  signer.on('done', function (signature) {
    t.ok(jws.verify(signature, 'HS256', secret), 'should verify');
    t.same(jws.decode(signature).payload, readfile('data.txt'), 'got all the data');
    t.end();
  });
  dataStream.pipe(signer.payload);
  signer.secret.end(secret);
});

test('Streaming sign: HMAC with the secret piped after construction', function (t) {
  const secretStream = readstream('data.txt');
  const secret = readfile('data.txt');
  const signer = jws.createSign({
    header: { alg: 'HS256' }
  });
  signer.on('done', function (signature) {
    t.ok(jws.verify(signature, 'HS256', secret), 'should verify');
    t.same(jws.decode(signature).payload, 'oh hey', 'got all the data');
    t.end();
  });
  secretStream.pipe(signer.secret);
  signer.payload.end('oh hey');
});

test('Streaming verify: HMAC with the secret written after construction', function (t) {
  const secret = 'shhhh';
  const signature = jws.sign({
    header: { alg: 'HS256' },
    payload: readfile('data.txt'),
    secret: secret
  });
  const verifier = jws.createVerify({
    algorithm: 'HS256',
    signature: signature
  });
  verifier.on('done', function (valid, decoded) {
    t.ok(valid, 'should verify');
    t.same(decoded.payload, readfile('data.txt'));
    t.end();
  });
  verifier.secret.end(secret);
});

test('Streaming sign: HMAC with no secret option and no secret ever supplied', function (t) {
  const signer = jws.createSign({
    header: { alg: 'HS256' },
    payload: 'forged'
  });
  var signature;
  try {
    signature = signer.sign();
    t.fail('should have errored');
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
  }
  t.notOk(signature, 'no signature should be produced');
  t.end();
});

test('Streaming verify: HMAC with no secret option and no secret ever supplied', function (t) {
  const forged = jws.sign({
    header: { alg: 'HS256' },
    payload: 'forged',
    secret: Buffer(0)
  });
  const verifier = jws.createVerify({
    algorithm: 'HS256',
    signature: forged
  });
  var valid = false;
  verifier.on('done', function (result) {
    valid = result;
  });
  try {
    valid = verifier.verify();
    t.fail('should have errored');
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
  }
  t.notOk(valid, 'forged token should not verify');
  t.end();
});
