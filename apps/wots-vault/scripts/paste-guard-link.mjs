// A background tab may not commit React updates between two CDP commands.
// Wait for the actual control instead of assuming that a delay was long enough.
export async function pasteGuardLink(evaluate, uri) {
  async function waitForControl(selector) {
    const expression = `Boolean(document.querySelector('${selector}'))`;
    for (let i = 0; i < 80; i++) {
      if (await evaluate(expression)) return;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    throw new Error(`Mobile Guard control did not appear: ${selector}`);
  }

  await waitForControl('[data-testid="guard-open-paste"]:enabled');
  await evaluate(`document.querySelector('[data-testid="guard-open-paste"]').click()`);
  await waitForControl('#mg-link');
  await evaluate(`(() => {
    const field = document.querySelector('#mg-link');
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set;
    setter.call(field, ${JSON.stringify(uri)});
    field.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  await waitForControl('.mg-paste button[type="submit"]:enabled');
  await evaluate(`document.querySelector('.mg-paste button[type="submit"]').click()`);
}
