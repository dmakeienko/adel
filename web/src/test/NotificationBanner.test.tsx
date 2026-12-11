import { afterEach, describe, it, expect } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { toast } from 'sonner';
import userEvent from '@testing-library/user-event';
import { NotificationBanner } from '../components/NotificationBanner';
import { NotificationProvider, useNotification } from '../contexts/NotificationContext';

interface TriggerProps {
  readonly message: string;
  readonly type?: 'success' | 'error' | 'info' | 'warning';
  readonly duration?: number;
}

function Trigger({ message, type, duration }: Readonly<TriggerProps>) {
  const { showNotification } = useNotification();
  return <button onClick={() => showNotification(message, type, duration)}>show</button>;
}

function setup(message: string, type?: 'success' | 'error' | 'info' | 'warning', duration?: number) {
  return render(
    <NotificationProvider>
      <Trigger message={message} type={type} duration={duration} />
      <NotificationBanner />
    </NotificationProvider>
  );
}

// Toasts live in sonner's global store, so one test's toasts would leak into the next.
afterEach(() => {
  toast.dismiss();
});

describe('NotificationBanner', () => {
  it('renders nothing when there are no notifications', () => {
    const { container } = render(
      <NotificationProvider>
        <NotificationBanner />
      </NotificationProvider>
    );
    expect(container.querySelector('.notification-container')).toBeNull();
  });

  it('displays a notification after showNotification is called', async () => {
    setup('Login successful', 'success');
    await userEvent.click(screen.getByRole('button', { name: 'show' }));
    expect(screen.getByText('Login successful')).toBeInTheDocument();
  });

  it('marks the toast with the notification type', async () => {
    setup('Something went wrong', 'error');
    await userEvent.click(screen.getByRole('button', { name: 'show' }));
    const notification = (await screen.findByText('Something went wrong')).closest('[data-sonner-toast]');
    expect(notification).toHaveAttribute('data-type', 'error');
  });

  it('removes the notification when the close button is clicked', async () => {
    setup('Dismissible', 'info');
    await userEvent.click(screen.getByRole('button', { name: 'show' }));
    expect(await screen.findByText('Dismissible')).toBeInTheDocument();
    // fireEvent avoids sonner's pointer-capture handling, which jsdom does not implement.
    fireEvent.click(screen.getByRole('button', { name: /close toast/i }));
    await waitFor(() => expect(screen.queryByText('Dismissible')).not.toBeInTheDocument());
  });

  it('auto-removes the notification after the duration expires', async () => {
    setup('Temporary', 'warning', 50);
    await userEvent.click(screen.getByRole('button', { name: 'show' }));
    expect(await screen.findByText('Temporary')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText('Temporary')).not.toBeInTheDocument(), { timeout: 3000 });
  });
});
