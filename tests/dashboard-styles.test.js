const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

function validateCssStructure(css) {
  const brackets = [];
  let quote = null;
  let comment = false;
  for (let i = 0; i < css.length; i++) {
    const pair = css.slice(i, i + 2);
    if (comment) {
      assert.notEqual(pair, '/*', 'Nested CSS comment can hide subsequent layout rules');
      if (pair === '*/') { comment = false; i++; }
      continue;
    }
    if (quote) {
      if (css[i] === '\\') i++;
      else if (css[i] === quote) quote = null;
      continue;
    }
    if (pair === '/*') { comment = true; i++; continue; }
    assert.notEqual(pair, '*/', 'Unexpected CSS comment terminator');
    if (css[i] === '"' || css[i] === "'") { quote = css[i]; continue; }
    if ('{(['.includes(css[i])) brackets.push(css[i]);
    if ('})]'.includes(css[i])) {
      assert.equal(brackets.pop(), { '}': '{', ')': '(', ']': '[' }[css[i]], 'Unbalanced CSS block');
    }
  }
  assert.equal(comment, false, 'Unterminated CSS comment');
  assert.equal(quote, null, 'Unterminated CSS string');
  assert.equal(brackets.length, 0, 'Unclosed CSS block');
}

validateCssStructure(fs.readFileSync(path.join(__dirname, '../server/dashboard/styles.css'), 'utf8'));
assert.throws(() => validateCssStructure('/* removed rule {\n.pager { display: flex; }\n/* next comment */'), /Nested CSS comment/);
assert.throws(() => validateCssStructure('.pager { display: flex;'), /Unclosed CSS block/);
validateCssStructure('/* comment */ .example::after { content: "/* {} */"; }');
console.log('PASS dashboard CSS structure and malformed-comment regression checks');
