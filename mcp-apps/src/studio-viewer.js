// One page for every view. A host opens the page that `tools/list` names for `osi_open_gui`, before it
// knows which studio will answer, so this page picks the view for each result. build.mjs puts the five
// views into VIEWS and their logic into VIEW_LOGIC, both by kind.

const LOGIC = { pickView, views: VIEW_LOGIC };
startWidget({
  name: 'osi-studio-viewer', uri: 'ui://osi/studio-viewer', app: null, title: 'Studio viewer', openLabel: 'Open in Desktop Studio',
  emptyText: 'There is no interactive view for this result. Open it in Desktop Studio.', views: Object.freeze(VIEWS),
});
