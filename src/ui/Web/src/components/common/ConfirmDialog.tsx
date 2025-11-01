import React, { forwardRef } from 'react';
import {
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  DialogContentText,
  Button,
  Box,
  Typography,
  useTheme,
  useMediaQuery,
  Paper,
  PaperProps,
} from '@mui/material';
import {
  Warning as WarningIcon,
  Error as ErrorIcon,
  Info as InfoIcon,
  CheckCircle as SuccessIcon,
  Help as QuestionIcon,
} from '@mui/icons-material';
import { motion, AnimatePresence } from 'framer-motion';

// Crear un componente Paper animado compatible
const MotionPaper = forwardRef<HTMLDivElement, PaperProps>((props, ref) => (
  <motion.div
    ref={ref}
    initial={{ opacity: 0, scale: 0.8, y: 20 }}
    animate={{ opacity: 1, scale: 1, y: 0 }}
    exit={{ opacity: 0, scale: 0.8, y: 20 }}
    transition={{ duration: 0.3, ease: 'easeOut' }}
  >
    <Paper {...props} />
  </motion.div>
));

export type ConfirmDialogType = 'warning' | 'error' | 'info' | 'success' | 'question';

interface ConfirmDialogProps {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  message: string;
  type?: ConfirmDialogType;
  confirmText?: string;
  cancelText?: string;
  confirmColor?: 'primary' | 'secondary' | 'error' | 'warning' | 'info' | 'success';
  loading?: boolean;
  maxWidth?: 'xs' | 'sm' | 'md' | 'lg' | 'xl';
  fullWidth?: boolean;
  disableBackdropClick?: boolean;
  disableEscapeKeyDown?: boolean;
}

const ConfirmDialog: React.FC<ConfirmDialogProps> = ({
  open,
  onClose,
  onConfirm,
  title,
  message,
  type = 'question',
  confirmText = 'Confirm',
  cancelText = 'Cancel',
  confirmColor = 'primary',
  loading = false,
  maxWidth = 'sm',
  fullWidth = true,
  disableBackdropClick = false,
  disableEscapeKeyDown = false,
}) => {
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('sm'));

  const getIcon = () => {
    const iconProps = {
      sx: {
        fontSize: 48,
        mb: 2,
      },
    };

    switch (type) {
      case 'warning':
        return <WarningIcon {...iconProps} color="warning" />;
      case 'error':
        return <ErrorIcon {...iconProps} color="error" />;
      case 'info':
        return <InfoIcon {...iconProps} color="info" />;
      case 'success':
        return <SuccessIcon {...iconProps} color="success" />;
      case 'question':
      default:
        return <QuestionIcon {...iconProps} color="primary" />;
    }
  };

  const getConfirmColor = () => {
    if (confirmColor !== 'primary') {
      return confirmColor;
    }

    switch (type) {
      case 'error':
        return 'error';
      case 'warning':
        return 'warning';
      case 'success':
        return 'success';
      case 'info':
        return 'info';
      default:
        return 'primary';
    }
  };

  const handleClose = (event: {}, reason?: string) => {
    if (loading) return;

    if (disableBackdropClick && reason === 'backdropClick') return;
    if (disableEscapeKeyDown && reason === 'escapeKeyDown') return;

    onClose();
  };

  const handleConfirm = () => {
    if (loading) return;
    onConfirm();
  };

  return (
    <AnimatePresence>
      {open && (
        <Dialog
          open={open}
          onClose={handleClose}
          maxWidth={maxWidth}
          fullWidth={fullWidth}
          fullScreen={isMobile}
          disableEscapeKeyDown={disableEscapeKeyDown}
          PaperComponent={MotionPaper}
          sx={{
            '& .MuiDialog-paper': {
              borderRadius: isMobile ? 0 : 2,
              boxShadow: theme.shadows[8],
            },
          }}
        >
          <DialogTitle
            sx={{
              textAlign: 'center',
              pb: 1,
              pt: 3,
            }}
          >
            <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
              {getIcon()}
              <Typography variant="h6" component="div">
                {title}
              </Typography>
            </Box>
          </DialogTitle>

          <DialogContent sx={{ textAlign: 'center', px: 3 }}>
            <DialogContentText
              sx={{
                fontSize: '1rem',
                color: 'text.primary',
                whiteSpace: 'pre-line',
              }}
            >
              {message}
            </DialogContentText>
          </DialogContent>

          <DialogActions
            sx={{
              justifyContent: 'center',
              gap: 2,
              px: 3,
              pb: 3,
              pt: 1,
            }}
          >
            <Button
              onClick={onClose}
              variant="outlined"
              disabled={loading}
              size={isMobile ? 'large' : 'medium'}
              sx={{ minWidth: 100 }}
            >
              {cancelText}
            </Button>
            <Button
              onClick={handleConfirm}
              variant="contained"
              color={getConfirmColor()}
              disabled={loading}
              size={isMobile ? 'large' : 'medium'}
              sx={{ minWidth: 100 }}
            >
              {loading ? 'Processing...' : confirmText}
            </Button>
          </DialogActions>
        </Dialog>
      )}
    </AnimatePresence>
  );
};

export default ConfirmDialog;