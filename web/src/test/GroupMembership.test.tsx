import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { GroupMembership } from '../components/GroupMembership';
import type { User } from '../types';
import api from '../services/api';

// Group names render as links to the group page, so the component needs router context.
const renderWithRouter = (ui: React.ReactElement) => {
  const router = createMemoryRouter(
    [{ path: '*', element: ui }],
    { initialEntries: ['/user/testuser'] }
  );
  return { router, ...render(<RouterProvider router={router} />) };
};

vi.mock('../services/api', () => ({
  default: {
    resolveGroups: vi.fn(),
    searchGroups: vi.fn(),
    addUserToGroup: vi.fn(),
    removeUserFromGroup: vi.fn(),
  },
}));

// One stable function, as the real provider supplies: a new one per render would rebuild
// the table's memoised columns and remount its buttons mid-interaction.
const showNotification = vi.fn();
vi.mock('../contexts/NotificationContext', () => ({
  useNotification: () => ({ showNotification }),
}));

// canSearch drives whether the debounced group-search effect runs at all. The render
// loop this suite guards against only occurs with it enabled, so it is switchable.
let canSearch = true;

vi.mock('../contexts/AuthContext', () => ({
  useAuth: () => ({ canBrowseDirectory: canSearch, canManageGroupMembers: true }),
}));

const DIRECT_DN = 'CN=Engineering,OU=Groups,DC=example,DC=com';
const NESTED_DN = 'CN=All Staff,OU=Groups,DC=example,DC=com';

const user: User = {
  dn: 'CN=Test User,OU=Users,DC=example,DC=com',
  sAMAccountName: 'testuser',
  enabled: true,
  memberOf: [DIRECT_DN],
};

describe('GroupMembership nested toggle', () => {
  beforeEach(() => {
    canSearch = true;
    vi.mocked(api.searchGroups).mockResolvedValue({ success: true, count: 0, groups: [] });
    vi.mocked(api.resolveGroups).mockResolvedValue({
      success: true,
      count: 2,
      groups: [
        {
          dn: DIRECT_DN,
          cn: 'Engineering',
          sAMAccountName: 'Engineering',
          description: 'Engineers',
        },
        {
          dn: NESTED_DN,
          cn: 'All Staff',
          sAMAccountName: 'All Staff',
          description: 'Everyone',
          nested: true,
        },
      ],
    });
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('shows only direct groups by default', async () => {
    renderWithRouter(<GroupMembership user={user} />);

    // Wait for the resolve call to settle before asserting on absence, otherwise the
    // nested row is merely late rather than filtered out.
    await screen.findByRole('button', { name: /^All \(/ });

    expect(screen.getByText('Engineering')).toBeInTheDocument();
    expect(screen.queryByText('All Staff')).not.toBeInTheDocument();
  });

  // The nested lookup is the slow call. The switch and the direct rows must not wait on it.
  it('shows the switch and direct rows before the nested lookup returns', async () => {
    let finish: (value: Awaited<ReturnType<typeof api.resolveGroups>>) => void = () => {};
    vi.mocked(api.resolveGroups).mockReturnValue(
      new Promise((resolve) => {
        finish = resolve;
      })
    );
    renderWithRouter(<GroupMembership user={user} />);

    // Both are there while the lookup is still pending.
    expect(screen.getByRole('button', { name: 'Direct only' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'All' })).toBeInTheDocument();
    expect(screen.getByText('Engineering')).toBeInTheDocument();

    // Switching early says what is happening rather than showing nothing new.
    fireEvent.click(screen.getByRole('button', { name: 'All' }));
    expect(screen.getByText('Loading inherited groups...')).toBeInTheDocument();

    finish({
      success: true,
      count: 2,
      groups: [
        { dn: DIRECT_DN, cn: 'Engineering', sAMAccountName: 'Engineering', description: 'Engineers' },
        { dn: NESTED_DN, cn: 'All Staff', sAMAccountName: 'All Staff', description: 'Everyone', nested: true },
      ],
    });

    expect(await screen.findByText('All Staff')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'All (2)' })).toBeInTheDocument();
    expect(screen.queryByText('Loading inherited groups...')).not.toBeInTheDocument();
  });

  it('resolves memberships from the user being viewed', async () => {
    renderWithRouter(<GroupMembership user={user} />);

    await waitFor(() => {
      expect(api.resolveGroups).toHaveBeenCalledWith(user.memberOf, true);
    });
  });

  it('renders nested groups after switching to All without crashing', async () => {
    renderWithRouter(<GroupMembership user={user} />);

    const allButton = await screen.findByRole('button', { name: /^All \(/ });
    fireEvent.click(allButton);

    await waitFor(() => {
      expect(screen.getByText('All Staff')).toBeInTheDocument();
    });
    expect(screen.getByText('Engineering')).toBeInTheDocument();
  });

  // Regression: passing a freshly filtered array as useReactTable's `data` (or a new
  // `columns` array) made the table rebuild and re-render in an unbounded loop, which
  // hung the tab with RESULT_CODE_HUNG. A settled component should be quiet, so any
  // sustained DOM churn while idle means the loop is back.
  it('settles instead of re-rendering forever once loaded', async () => {
    const { container } = renderWithRouter(<GroupMembership user={user} />);

    fireEvent.click(await screen.findByRole('button', { name: /^All \(/ }));
    await waitFor(() => {
      expect(screen.getByText('All Staff')).toBeInTheDocument();
    });

    let mutations = 0;
    const observer = new MutationObserver((records) => {
      mutations += records.length;
    });
    observer.observe(container, {
      childList: true,
      subtree: true,
      attributes: true,
      characterData: true,
    });
    await new Promise((resolve) => setTimeout(resolve, 300));
    observer.disconnect();

    // A quiet component produces no mutations; the looping version produced hundreds.
    expect(mutations).toBeLessThan(20);
  });
});

describe('GroupMembership remove and add flow', () => {
  const NEW_GROUP = {
    dn: 'CN=Platform,OU=Groups,DC=example,DC=com',
    cn: 'Platform',
    sAMAccountName: 'platform-sam',
    description: 'Platform team',
  };

  beforeEach(() => {
    canSearch = true;
    vi.mocked(api.resolveGroups).mockResolvedValue({
      success: true,
      count: 2,
      groups: [
        {
          dn: DIRECT_DN,
          cn: 'Engineering',
          sAMAccountName: 'Engineering',
          description: 'Engineers',
        },
        {
          dn: NESTED_DN,
          cn: 'All Staff',
          sAMAccountName: 'All Staff',
          description: 'Everyone',
          nested: true,
        },
      ],
    });
    vi.mocked(api.searchGroups).mockResolvedValue({
      success: true,
      count: 1,
      groups: [NEW_GROUP],
    });
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('no longer renders checkboxes or a Save step', async () => {
    renderWithRouter(<GroupMembership user={user} />);
    await screen.findByText('Engineering');

    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Remove from Engineering' })).toBeInTheDocument();
  });

  it('asks for confirmation first, and cancelling makes no request', async () => {
    renderWithRouter(<GroupMembership user={user} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Remove from Engineering' }));

    expect(screen.getByRole('button', { name: 'Confirm removing from Engineering' })).toBeInTheDocument();
    expect(api.removeUserFromGroup).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    expect(screen.getByRole('button', { name: 'Remove from Engineering' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Confirm removing/ })).not.toBeInTheDocument();
    expect(api.removeUserFromGroup).not.toHaveBeenCalled();
  });

  it('removes on confirm using the group sAMAccountName, then refreshes', async () => {
    vi.mocked(api.removeUserFromGroup).mockResolvedValue({ success: true });
    const onUpdate = vi.fn();
    renderWithRouter(<GroupMembership user={user} onUpdate={onUpdate} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Remove from Engineering' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm removing from Engineering' }));

    await waitFor(() =>
      expect(api.removeUserFromGroup).toHaveBeenCalledWith('testuser', 'Engineering')
    );
    await waitFor(() => expect(onUpdate).toHaveBeenCalledTimes(1));
  });

  it('keeps the row and does not refresh when the server refuses', async () => {
    vi.mocked(api.removeUserFromGroup).mockResolvedValue({
      success: false,
      error: 'Permission denied',
    });
    const onUpdate = vi.fn();
    renderWithRouter(<GroupMembership user={user} onUpdate={onUpdate} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Remove from Engineering' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm removing from Engineering' }));

    await waitFor(() => expect(api.removeUserFromGroup).toHaveBeenCalled());
    expect(onUpdate).not.toHaveBeenCalled();
    expect(await screen.findByRole('button', { name: 'Remove from Engineering' })).toBeInTheDocument();
  });

  it('offers no remove button for inherited groups', async () => {
    renderWithRouter(<GroupMembership user={user} />);

    fireEvent.click(await screen.findByRole('button', { name: /^All \(/ }));
    await screen.findByText('All Staff');

    expect(screen.queryByRole('button', { name: 'Remove from All Staff' })).not.toBeInTheDocument();
    expect(screen.getByText('Inherited')).toBeInTheDocument();
  });

  it('adds a searched group immediately, by sAMAccountName, and clears the search', async () => {
    vi.mocked(api.addUserToGroup).mockResolvedValue({ success: true });
    const onUpdate = vi.fn();
    renderWithRouter(<GroupMembership user={user} onUpdate={onUpdate} />);
    await screen.findByText('Engineering');

    const box = screen.getByPlaceholderText('Search groups to add...');
    fireEvent.change(box, { target: { value: 'plat' } });
    fireEvent.click(await screen.findByText('Platform team'));

    await waitFor(() =>
      expect(api.addUserToGroup).toHaveBeenCalledWith('testuser', 'platform-sam')
    );
    await waitFor(() => expect(onUpdate).toHaveBeenCalledTimes(1));
    expect(box).toHaveValue('');
  });

  it('keeps the search text when adding fails', async () => {
    vi.mocked(api.addUserToGroup).mockResolvedValue({ success: false, error: 'Permission denied' });
    const onUpdate = vi.fn();
    renderWithRouter(<GroupMembership user={user} onUpdate={onUpdate} />);
    await screen.findByText('Engineering');

    const box = screen.getByPlaceholderText('Search groups to add...');
    fireEvent.change(box, { target: { value: 'plat' } });
    fireEvent.click(await screen.findByText('Platform team'));

    await waitFor(() => expect(api.addUserToGroup).toHaveBeenCalled());
    expect(onUpdate).not.toHaveBeenCalled();
    expect(box).toHaveValue('plat');
  });
});
